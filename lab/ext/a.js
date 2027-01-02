(()=>{const V={37445:'Google Inc. (Intel)',37446:'ANGLE (Intel, Mesa Intel(R) UHD Graphics 630 (CFL GT2), OpenGL 4.6)',3379:16384,34024:16384,34076:16384};
for(const C of [window.WebGLRenderingContext,window.WebGL2RenderingContext]){if(!C)continue;const real=C.prototype.getParameter;
C.prototype.getParameter=new Proxy(real,{apply(t,self,a){const r=Reflect.apply(t,self,a);return a[0] in V&&r!==null?V[a[0]]:r}})}})()
