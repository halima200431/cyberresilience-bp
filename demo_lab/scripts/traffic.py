"""One bounded normal journey, exclusively against this loopback laboratory."""
import http.cookiejar
from html.parser import HTMLParser
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from .manage import LAB, port


class Form(HTMLParser):
    def __init__(self,html):
        super().__init__(); self.fields={}; self.selection=None; self.feed(html)
    def handle_starttag(self,tag,attrs):
        attrs=dict(attrs)
        if tag=='input' and attrs.get('type')=='hidden': self.fields[attrs['name']]=attrs.get('value','')
        if tag=='select': self.selection=attrs.get('name')
        if tag=='option' and self.selection: self.fields.setdefault(self.selection,attrs.get('value',''))
    def handle_endtag(self,tag):
        if tag=='select': self.selection=None


def normalized(path):
    path=urllib.parse.urlsplit(path).path
    path=re.sub(r'/accounts/[0-9]+$', '/accounts/{account_id}',path)
    return re.sub(r'/(confirm|receipt)/[a-f0-9]{32}$',r'/\1/{reference}',path)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None


class Journey:
    MAX_REQUESTS=40
    def __init__(self):
        self.origin=f'http://localhost:{port()}'
        self.jar=http.cookiejar.CookieJar()
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(self.jar),NoRedirect())
        self.rows=[]; self.sensitive=[]

    def request(self,path,data=None):
        url=urllib.parse.urljoin(self.origin,path)
        while True:
            if urllib.parse.urlsplit(url)[:2]!=urllib.parse.urlsplit(self.origin)[:2]:
                raise RuntimeError('Refusing a destination outside the local laboratory')
            if len(self.rows)>=self.MAX_REQUESTS: raise RuntimeError('Request budget exhausted')
            time.sleep(.2)
            headers={'User-Agent':'RESILIX-BANK-normal-validation/1.0'}
            if data is not None: headers['Origin']=self.origin
            req=urllib.request.Request(url,data=urllib.parse.urlencode(data).encode() if data is not None else None,headers=headers)
            started=time.monotonic()
            try: response=self.opener.open(req,timeout=8)
            except urllib.error.HTTPError as exc: response=exc
            with response:
                body=response.read(1_000_000).decode('utf-8'); status=response.code; response_headers=response.headers
            self.sensitive.extend(cookie.value for cookie in self.jar)
            assert response_headers.get('X-Resilix-Lab')=='bank-v1','Unexpected service: credentials will not be sent'
            self.rows.append(dict(method=req.get_method(),path=normalized(url),status=status,
                                  duration_s=round(time.monotonic()-started,4),request_id=response_headers.get('X-Request-ID')))
            assert status in (200,303),f'Unexpected HTTP {status} at {normalized(url)}'
            if status==303:
                url=urllib.parse.urljoin(url,response_headers['Location']); data=None; continue
            fields=Form(body).fields
            self.sensitive.extend(value for key,value in fields.items() if key in ('csrf_token','idempotency_key'))
            return body,urllib.parse.urlsplit(url).path,fields


def run():
    client=Journey()
    html,_,_=client.request('/')
    assert 'RESILIX BANK' in html
    for path in ('/health','/support','/static/css/bank.css','/static/js/bank.js'): client.request(path)
    access=json.loads((LAB/'runtime/credentials.json').read_text(encoding='utf-8'))['users'][0]
    client.sensitive.append(access['password'])
    _,_,fields=client.request('/login')
    _,path,_=client.request('/login',dict(csrf_token=fields['csrf_token'],**access))
    assert path=='/dashboard'
    for path in ('/accounts','/accounts/11','/transactions?direction=debit','/profile'): client.request(path)
    _,_,fields=client.request('/transfers')
    assert fields['source_account']=='11' and fields['beneficiary']=='1','Unexpected fixture: stop before transfer'
    _,confirmation,fields=client.request('/transfers',dict(fields,amount='1.00',memo='Validation normale du laboratoire'))
    assert confirmation.startswith('/transfers/confirm/')
    confirmation_data=dict(csrf_token=fields['csrf_token'],confirmed='yes')
    html,receipt,_=client.request(confirmation,confirmation_data)
    assert 'Virement simulé confirmé' in html and receipt.startswith('/transfers/receipt/')
    _,again,_=client.request(confirmation,confirmation_data)
    assert again==receipt
    _,_,fields=client.request('/profile')
    client.request('/profile',dict(csrf_token=fields['csrf_token'],notifications='important'))
    _,_,fields=client.request('/dashboard')
    _,path,_=client.request('/logout',dict(csrf_token=fields['csrf_token']))
    assert path=='/', 'Logout must redirect to home'
    _,protected_path,_=client.request('/dashboard')
    assert protected_path=='/login', 'Private session still accessible after logout'
    result=dict(origin=client.origin,max_requests=client.MAX_REQUESTS,request_count=len(client.rows),
                delay_s=.2,transfer_cents=100,idempotent_receipt=True,logout=True,requests=client.rows)
    return result,client.sensitive


if __name__=='__main__':
    result,_=run(); print(json.dumps(result,ensure_ascii=True,indent=2))
