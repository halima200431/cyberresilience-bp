// Offline simulator: executes the actual exported Code nodes and graph expressions.
// HTTP responses are explicit fixtures; Wait only models time/form confirmation.
// Authentication, credential verification and n8n persistence are NOT emulated.
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const workflow = JSON.parse(fs.readFileSync(path.join(__dirname, '../soar/workflows/incident-intake.json'), 'utf8'));
const nodes = new Map(workflow.nodes.map(node => [node.name, node]));
const args = JSON.parse(fs.readFileSync(0, 'utf8'));
let clock = Date.parse('2026-12-13T12:00:00Z');
class Clock extends Date {
  constructor(...values) { super(...(values.length ? values : [clock])); }
  static now() { return clock; }
}
const outputs = {};
const trace = [];
const requests = [];
let response = null;
let latest = null;
let executionError = null;
let statusReads = 0;
const usedMocks = [];
class MissingMock extends Error {}
function context(input) {
  return {
    Date: Clock,
    $json: input,
    $input: {first: () => ({json: input}), all: () => [{json: input}]},
    $: name => ({first: () => {
      if (!(name in outputs)) throw new Error('No output for ' + name);
      return {json: outputs[name]};
    }}),
    $execution: {id:'test-execution',resumeFormUrl: 'https://example.invalid/PRIVATE-RESUME-URL'},
  };
}
function expression(value, input) {
  if (typeof value !== 'string' || !value.startsWith('=')) return value;
  if (!value.startsWith('={{') || !value.endsWith('}}')) throw new Error('Unsupported expression');
  return vm.runInNewContext('(' + value.slice(3, -2).trim() + ')', context(input), {timeout: 1000});
}

function mockHttp(node, input) {
  const method = (node.parameters.method || 'GET').toUpperCase();
  const url = expression(node.parameters.url, input);
  const body = node.parameters.sendBody ? expression(node.parameters.jsonBody, input) : undefined;
  const path = new URL(url).pathname;
  const isolated = /^SIM-INC-[a-f0-9]{64}$/.test(args.incident.incident_id);
  const isolatedPath = '/api/v1/isolated-soar/' + encodeURIComponent(args.incident.incident_id);
  const expectedStatusPath = (isolated ? isolatedPath : '/api/v1/incidents/' + encodeURIComponent(args.incident.incident_id)) + '/status';
  let operation;
  if (method === 'POST' && path === (isolated ? isolatedPath+'/context' : '/api/v1/grc/incidents/evaluate')) {
    operation = 'evaluate';
  } else if (isolated && method === 'POST' && path === isolatedPath+'/report') {
    operation = 'report';
  } else if (path === expectedStatusPath && method === 'POST') {
    if (body.status === 'awaiting_approval') operation = 'awaiting';
    else if (['expired', 'blocked'].includes(body.status)) operation = 'final_status';
  } else if (path === expectedStatusPath && method === 'GET') {
    operation = statusReads++ === 0 ? 'decision' : 'deadline_decision';
  }
  if (!operation || !Object.prototype.hasOwnProperty.call(args.http || {}, operation)) {
    throw new MissingMock('No explicit HTTP fixture for ' + method + ' ' + path);
  }
  const mock = args.http[operation];
  const status = mock.status_code === undefined ? 200 : mock.status_code;
  requests.push({operation, method, url, ...(body === undefined ? {} : {body}),
    at: new Clock().toISOString(), status_code: mock.error ? null : status});
  usedMocks.push(operation);
  if (mock.error) throw new Error(mock.error);
  if (status < 200 || status >= 300) throw new Error('HTTP ' + status + ': ' + JSON.stringify(mock.body));
  if (!Object.prototype.hasOwnProperty.call(mock, 'body')) throw new MissingMock('HTTP fixture body missing');
  // Deliberately do not validate/correct an invalid backend response here:
  // the actual exported nodes must enforce their own response checks.
  return mock.body;
}

function interval(amount, unit) {
  const factor = {seconds:1000, minutes:60000, hours:3600000}[unit];
  if (!factor || !Number.isFinite(amount) || amount < 0) throw new Error('Unsupported wait interval');
  return amount * factor;
}
function conditions(spec, input) {
  const values = spec.conditions.map(rule => {
    const left = expression(rule.leftValue, input);
    if (rule.operator.operation === 'true') return left === true;
    if (rule.operator.operation === 'equals') return left === rule.rightValue;
    throw new Error('Unsupported condition');
  });
  return spec.combinator === 'or' ? values.some(Boolean) : values.every(Boolean);
}
function runNode(name, input) {
  const node = nodes.get(name);
  trace.push(name);
  let output = input;
  let port = 0;
  try {
    switch (node.type) {
      case 'n8n-nodes-base.webhook': break;
      case 'n8n-nodes-base.code': {
        const result = vm.runInNewContext('(function(){' + node.parameters.jsCode + '\n})()', context(input), {timeout: 1000});
        if (!Array.isArray(result) || result.length !== 1) throw new Error('Expected single workflow item');
        output = result[0].json;
        break;
      }
      case 'n8n-nodes-base.httpRequest': {
        output = mockHttp(node, input);
        break;
      }
      case 'n8n-nodes-base.if':
        port = conditions(node.parameters.conditions, input) ? 0 : 1;
        break;
      case 'n8n-nodes-base.switch': {
        port = node.parameters.rules.values.findIndex(rule => conditions(rule.conditions, input));
        if (port < 0) port = node.parameters.rules.values.length;
        break;
      }
      case 'n8n-nodes-base.respondToWebhook':
        if (response) throw new Error('Multiple webhook responses');
        response = {status: expression(node.parameters.options.responseCode, input),
          body: expression(node.parameters.responseBody, input)};
        break;
      case 'n8n-nodes-base.wait':
        if (node.parameters.resume === 'timeInterval') {
          clock += interval(node.parameters.amount, node.parameters.unit);
        } else if (node.parameters.resume === 'form') {
          clock += args.form_timeout
            ? interval(node.parameters.resumeAmount, node.parameters.resumeUnit)
            : (args.wait_ms === undefined ? 1000 : args.wait_ms);
          output = args.form_timeout ? input : {
            confirmation: 'Review recorded in FastAPI', submittedAt: new Clock().toISOString(),
            ...(args.submission || {}),
          };
        } else throw new Error('Unsupported Wait mode');
        break;
      default: throw new Error('Unsupported node type: ' + node.type);
    }
  } catch (error) {
    if (error instanceof MissingMock) throw error;
    if (node.onError !== 'continueErrorOutput') {
      executionError = {node:name, message:error.message};
      latest = null;
      return;
    }
    output = {error: {message: error.message}};
    port = 1;
  }
  outputs[name] = output;
  latest = output;
  const targets = workflow.connections[name]?.main[port] || [];
  if (targets.length > 1) throw new Error('Simulator supports sequential branches only');
  for (const target of targets) runNode(target.node, output);
}
if (args.node) {
  Object.assign(outputs, args.outputs || {});
  const node = nodes.get(args.node);
  try {
    latest = vm.runInNewContext('(function(){' + node.parameters.jsCode + '\n})()', context(args.input), {timeout:1000})[0].json;
  } catch (error) {
    executionError = {node:args.node, message:error.message};
  }
} else {
  runNode('Webhook', {body:args.incident, headers:{'x-webhook-token':'TEST-SECRET-DO-NOT-RETAIN'}});
}
process.stdout.write(JSON.stringify({trace, requests, response, final:latest, outputs,
  execution_error:executionError, used_mocks:usedMocks, clock:new Clock().toISOString()}));
