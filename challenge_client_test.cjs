const fs=require('fs'),vm=require('vm'),assert=require('assert');
const source=fs.readFileSync(process.argv[2]+'/botguard.go','utf8').split('const defaultChallengeHTML = `')[1].split('`\n')[0];
const js=source.split('<script>')[1].split('</script>')[0].replace('{{.Token}}','"token"').replace('{{.Difficulty}}','15').replace('{{.VerifyPath}}','"/__bg/verify"');
async function scenario(name,opts={}) {
 let timer,redirects=[],reloads=0,posts=0;
 const ctx={URL,TextEncoder,Uint8Array,Math,Intl,AbortController,screen:{width:1920,height:1080},navigator:{hardwareConcurrency:8},
  location:{href:'https://example.com/post/12?q=test',replace:x=>redirects.push(x),reload:()=>reloads++},
  setTimeout:(fn,ms)=>{if(ms===10000) timer=fn;return 1;},clearTimeout:()=>{},
  sessionStorage:{removeItem:()=>{if(opts.storage)throw Error('denied')}},
  crypto:opts.missing?undefined:{subtle:{digest:opts.reject?()=>Promise.reject(Error('failed')):opts.hang?()=>new Promise(()=>{}):()=>Promise.resolve(new Uint8Array(32).buffer)}},
  fetch:()=>{posts++;return opts.networkHang?new Promise(()=>{}):Promise.resolve({ok:!opts.badResponse});}};
 ctx.self=ctx;
 const promise=vm.runInNewContext(js,ctx);
 await new Promise(r=>setImmediate(r));
 if(opts.hang||opts.networkHang) timer(); else await promise;
 if(opts.success){assert.equal(reloads,1);assert.equal(redirects.length,0)}else{assert.equal(redirects.length,1);const dest=new URL(redirects[0]);assert.equal(dest.pathname,'/post/12');assert.equal(dest.searchParams.get('q'),'test');assert.equal(dest.searchParams.get('_bg_check'),'checkbox');timer();assert.equal(redirects.length,1)}
 console.log('PASS',name);
}
(async()=>{await scenario('success',{success:true});await scenario('storage denied after success',{success:true,storage:true});await scenario('WebCrypto missing',{missing:true});await scenario('digest rejects',{reject:true});await scenario('digest never settles',{hang:true});await scenario('fetch never settles',{networkHang:true});await scenario('verification rejected',{badResponse:true});})().catch(e=>{console.error(e);process.exit(1)});
