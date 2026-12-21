import {defineConfig} from 'vite';
export default defineConfig({server:{host:'127.0.0.1',port:5173,strictPort:true,proxy:{'/studio-api':{target:'http://127.0.0.1:5174',changeOrigin:false}}},preview:{host:'127.0.0.1',port:5173,strictPort:true,proxy:{'/studio-api':{target:'http://127.0.0.1:5174',changeOrigin:false}}}});
