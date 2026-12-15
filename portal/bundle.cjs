const fs=require('fs'), path=require('path');
const result=require('esbuild').buildSync({
 nodePaths:[path.dirname(require.resolve('jsdom/package.json'))+'/..'],entryPoints:[path.join(__dirname,'runner.cjs')],target:'node16',platform:'node',
 bundle:true,minify:true,write:false,external:['canvas']
});
const bundled=result.outputFiles[0].text.replace('require.resolve("./xhr-sync-worker.js")','null');
fs.writeFileSync(path.resolve(__dirname,'../root/usr/lib/campusnet/runner.js'),bundled);
