import unittest,tempfile,zipfile,json
from pathlib import Path
import numpy as np
import v8,v8_data as d,proactive as p
from threadpoolctl import threadpool_limits

def rows(s,base,step,n=140):
    return [dict(scenario=s,start=i*step,end=(i+1)*step,target=int(i in (5,6,7)),attack=int(i in (5,6,7)),rule=int(i==7),**{k:(15 if i in (5,6,7) else i%3) for k in base}) for i in range(n)]
class TestV8(unittest.TestCase):
    def test_causal(self):
        for branch,base,step in [('network',p.FEATURES,30),('web',d.WEB_BASE,10)]:
            r=rows('a',base,step);x,s,n=d.arrays(r,base,step,branch);r[-1][base[0]]=9000;xx,ss,_=d.arrays(r,base,step,branch);np.testing.assert_array_equal(x[:-1],xx[:-1]);np.testing.assert_array_equal(s[:-1],ss[:-1]);r[0]['target']=1-r[0]['target'];xxx,sss,_=d.arrays(r,base,step,branch);np.testing.assert_array_equal(xx,xxx);np.testing.assert_array_equal(ss,sss)
    def test_gap(self):
        r=rows('a',d.WEB_BASE,10);r.pop(1);_,s,_=d.arrays(r,d.WEB_BASE,10,'web');self.assertEqual(s[1,-2,-1],0);self.assertEqual(s[1,-3,-1],1)
    def test_duplicate_mixed(self):
        r=rows('a',p.FEATURES,30);r[1]['start']=r[0]['start'];self.assertRaises(ValueError,d.arrays,r,p.FEATURES,30,'network');r=rows('a',p.FEATURES,30);r[1]['scenario']='b';self.assertRaises(ValueError,d.arrays,r,p.FEATURES,30,'network')
    def test_missing_feature(self):
        r=rows('a',p.FEATURES,30);del r[0]['flows'];self.assertRaises(KeyError,d.arrays,r,p.FEATURES,30,'network')
    def test_fit_guard(self):self.assertRaises(ValueError,v8.fit,'boosting',('hold',),('train',),{}, {})
    def test_weights(self):
        y=np.array([0,0,0,1,0,1]);s=np.array(['a']*4+['b']*2);w=v8.weights(y,s);self.assertAlmostEqual(w[:3].sum(),w[3]);self.assertAlmostEqual(w[4],w[5]);self.assertAlmostEqual(w[3],w[5])
    def test_metrics_paired(self):
        r=rows('a',p.FEATURES,30);f=np.zeros(len(r),bool);f[5]=True;g=np.zeros(len(r),bool);g[7]=True;a=v8.metrics({'a':r},{'a':f},{'a':(150,400)},30);b=v8.metrics({'a':r},{'a':g},{'a':(150,400)},30);self.assertEqual(a['tp'],1);self.assertEqual(a['fn'],2);self.assertEqual(v8.timing(a,b)['mean_gain_seconds'],60);self.assertFalse(v8.gate(a,v8.timing(a,b))['recall']);self.assertFalse(v8.gate(a,v8.timing(a,v8.metrics({'a':r},{'a':np.zeros(len(r),bool)},{'a':(150,400)},30)))['paired_all'])
    def test_cut_ties(self):self.assertEqual(v8.cut(np.ones(150),np.zeros(150),.001),1.)
    def test_fit_reload(self):
        for branch,base,step in [('network',p.FEATURES,30),('web',d.WEB_BASE,10)]:
            g={'a':rows('a',base,step)};aa={'a':d.arrays(g['a'],base,step,branch)}
            with tempfile.TemporaryDirectory() as t,threadpool_limits(limits=1):
                for m in v8.METHODS:
                    model=v8.fit(m,('a',),('a',),g,aa);meta={'sequence_dim':aa['a'][1].shape[2]};v8.save_model(Path(t),m,model,meta);re,_=v8.load_model(Path(t),m);np.testing.assert_allclose(v8.predict(m,model,aa['a']),v8.predict(m,re,aa['a']),rtol=1e-6,atol=1e-7)
    def test_paired_lds(self):
        h=d.HOSTS[0];e=f'{h}/suricata/eve.json';a=f'{h}/apache2/{h}-access.log';times=['2020-03-04T19:18:30+00:00','2020-03-04T19:18:40+00:00','2020-03-04T19:19:30+00:00'];events=[dict(timestamp=t,event_type='http',src_ip='a',dest_ip='b',dest_port=80,http=dict(http_method='GET',url='/test',status=404)) for t in times];events.append(dict(timestamp=times[0],event_type='alert',alert=dict(signature='WEB scan')));events.append(dict(timestamp=times[1],event_type='flow',flow=dict(start=times[0],end=times[2])))
        with tempfile.TemporaryDirectory() as tmp:
            zpath=Path(tmp)/'fixture.zip'
            with zipfile.ZipFile(zpath,'w') as z:
                z.writestr('data/'+e,'\n'.join(map(json.dumps,events))+'\n');z.writestr('labels/'+e,'nikto,0\nnikto,nikto\nupload,upload\nnikto,0\nnikto,0\n');z.writestr('data/'+a,'x [04/Mar/2020:19:18:30 +0000]\nx [04/Mar/2020:19:19:30 +0000]\n');z.writestr('labels/'+a,'nikto,nikto\nupload,upload\n')
            with zipfile.ZipFile(zpath) as z:
                r,ep,q=d.web_group(z,d.inventory(z),h);self.assertEqual(q['http'],3);self.assertEqual(r[0]['http_count'],1);self.assertEqual(r[0]['rule'],1);self.assertEqual(r[0]['target'],1);self.assertEqual(r[-1]['target'],0);self.assertEqual(q['target_windows'],2)
    def test_split(self):
        for tr,c,h in v8.folds(d.HOSTS[:3]):self.assertNotIn(d.HOSTS[3],tr+(c,h));self.assertNotIn(c,tr);self.assertNotIn(h,tr)
if __name__=='__main__':unittest.main()
