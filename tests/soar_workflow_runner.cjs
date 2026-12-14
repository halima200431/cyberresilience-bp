// Offline simulator: executes the actual exported Code nodes and graph expressions.
// HTTP, Wait, authentication, credentials and n8n persistence are NOT emulated.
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
function context(input) {
  return {
    Date: Clock,
    $json: input,
    $input: {first: () => ({json: input}), all: () => [{json: input}]},
    $: name => ({first: () => {
      if (!(name in outputs)) throw new Error('No output for ' + name);
      return {json: outputs[name]};
    }}),
    $execution: {resumeFormUrl: 'https://example.invalid/PRIVATE-RESUME-URL'},
  };
}
function expression(value, input) {
  if (typeof value !== 'string' || !value.startsWith('=')) return value;
  return vm.runInNewContext('(' + value.slice(3, -2).trim() + ')', context(input), {timeout: 1000});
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
        requests.push({url: expression(node.parameters.url, input), method: node.parameters.method || 'GET',
          body: expression(node.parameters.jsonBody, input)});
        if (args.http_error) throw new Error(args.http_error);
        if (!args.evaluation) throw new Error('No simulated backend response');
        output = args.evaluation;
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
        clock += args.wait_ms === undefined ? 1000 : args.wait_ms;
        output = args.expired ? input : {
          decision: 'approved', reason: 'Simulated continuity review',
          submittedAt: new Clock().toISOString(), ...(args.submission || {}),
        };
        break;
      default: throw new Error('Unsupported node type: ' + node.type);
    }
  } catch (error) {
    if (node.onError !== 'continueErrorOutput') throw error;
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
  latest = vm.runInNewContext('(function(){' + node.parameters.jsCode + '\n})()', context(args.input), {timeout:1000})[0].json;
} else {
  runNode('Webhook', {body:args.incident, headers:{'x-webhook-token':'TEST-SECRET-DO-NOT-RETAIN'}});
}
process.stdout.write(JSON.stringify({trace, requests, response, final:latest, outputs}));
