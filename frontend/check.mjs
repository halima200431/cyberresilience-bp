import {chromium} from 'playwright-core'
import fs from 'node:fs'
const pw=fs.readFileSync(0,'utf8').trim()
const b=await chromium.launch({channel:'chrome',headless:true})
try{
const p=await b.newPage({viewport:{width:1440,height:960}})
p.on('pageerror',e=>console.log('error',e.name))
p.on('response',r=>{if(r.status()>=400)console.log(r.status(),new URL(r.url()).pathname.split('/').slice(0,4))})
await p.goto('http://127.0.0.1:5199')
await p.getByText('Se connecter',{exact:true}).first().click()
await p.fill('[name=username]','fixture')
await p.fill('[name=password]',pw)
await p.click('form button')
await p.waitForSelector('nav button')
await p.waitForLoadState('networkidle')
const path=process.env.RESILIX_SCREENSHOT_DIR || '../docs/sunset/'
fs.mkdirSync(path,{recursive:true})
for(const theme of ['light','dark']){
 if(theme==='dark')await p.locator('.topbar button').last().click()
 for(let i=0;i<await p.locator('nav button').count();i++){
 await p.locator('nav button').nth(i).click()
 await p.waitForTimeout(300)
 console.log(theme,i,await p.evaluate(()=>document.body.scrollWidth-innerWidth))
 await p.screenshot({path:path+theme+i+'.png',fullPage:true})
 }
}
}finally{await b.close()}