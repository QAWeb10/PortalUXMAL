(() => {
'use strict';
const KEY='portaluxmal-dashboards-auth-v3';
const ADMIN_EMAIL='admin.uxmal@portaluxmal.example';
const client=supabase.createClient('https://mefshrfkdtmvfrcpzumi.supabase.co','sb_publishable_l5ePHIP97cfvmMIKQw9Ilg_7KnK94Ty',{auth:{storageKey:KEY,persistSession:true,autoRefreshToken:true,detectSessionInUrl:false}});
const tables=Object.freeze({Reportes:'uxmal_reportes',Auditoria_Recibo:'uxmal_auditoria_recibo',Auditoria_Recibo_Borrador:'uxmal_auditoria_recibo_borrador',Auditoria_Recibo_Borrador_Bloques:'uxmal_auditoria_recibo_borrador_bloques',incidencias_recibo:'uxmal_incidencias_recibo'});
const functions=Object.freeze({obtener_siguiente_consecutivo:'uxmal_obtener_siguiente_consecutivo',obtener_siguiente_consecutivo_incidencia:'uxmal_obtener_siguiente_consecutivo_incidencia',buscar_lpn_almacenaje:'uxmal_buscar_lpn_almacenaje',registrar_alerta:'uxmal_registrar_alerta'});
const operaciones=Object.freeze({
 from(name){if(!Object.hasOwn(tables,name))throw Error('Tabla no autorizada');return client.from(tables[name]);},
 rpc(name,...args){if(!Object.hasOwn(functions,name))throw Error('Función no autorizada');return client.rpc(functions[name],...args);},
 get storage(){return client.storage;}
});
const ls=localStorage;
let user=null;
function clear(){
 for(const k of ['uxmal:usuarioPortal','uxmal:adminPortal','uxmal:permisoDashboards','uxmal:sesionActiva','uxmal:tipoUsuario'])ls.removeItem(k);
 user=null;
}
function profile(){return user?{...user}:null;}
const isAdmin=()=>user?.rol==='ADMIN';
const privileged=()=>!!user&&['ADMIN','VISUALIZADOR'].includes(user.rol);
function sync(){
 let old={};try{old=JSON.parse(ls.getItem('uxmal:sesionActiva')||'{}').datos||{};}catch{}
 ls.setItem('uxmal:usuarioPortal',user.nombre);ls.setItem('uxmal:adminPortal',String(isAdmin()));ls.setItem('uxmal:permisoDashboards',String(privileged()));ls.removeItem('uxmal:tipoUsuario');
 ls.setItem('uxmal:sesionActiva',JSON.stringify({datos:{...user,turno:old.nombre===user.nombre?old.turno||'MIXTO':'MIXTO',fecha:old.nombre===user.nombre?old.fecha||'':new Date().toLocaleDateString('es-MX')},inicio:Date.now()}));
}
async function obtenerPerfil(){
 const {data,error}=await client.rpc('uxmal_perfil');
 if(error)throw Error('Supabase aceptó el ingreso, pero no pudo consultar el perfil UXMAL: '+error.message);
 if(!data?.nombre||!data?.rol)throw Error('La cuenta existe en Dashboards, pero no tiene un perfil activo en UXMAL.');
 user={...data,admin:data.rol==='ADMIN'};sync();return profile();
}
function loginEmail(name){
 const n=String(name||'').trim().toLowerCase();
 // Respetar direcciones reales (incluido el administrador existente).
 if(n.includes('@'))return n;
 if(n==='felix montoya'||n==='admin uxmal')return ADMIN_EMAIL;
 return n.normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]+/g,'.').replace(/^\.+|\.+$/g,'').slice(0,60).replace(/\.+$/g,'')+'@portaluxmal.example';
}
function hexBytes(s){
 if(typeof s!=='string'||s.length%2||!/^[0-9a-f]+$/i.test(s))throw Error('Desafío inválido');
 return Uint8Array.from(s.match(/.{2}/g),x=>parseInt(x,16));
}
async function legacyProof(password,challenge){
 if(!window.crypto?.subtle)throw Error('El portal necesita HTTPS para activar la contraseña anterior');
 const subtle=window.crypto.subtle;
 const iterations=Number(challenge.iterations);
 if(!Number.isInteger(iterations)||iterations<1||iterations>400000)throw Error('Desafío inválido');
 const base=await subtle.importKey('raw',new TextEncoder().encode(password),'PBKDF2',false,['deriveBits']);
 const key=await subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:hexBytes(challenge.salt),iterations},base,256);
 const hmac=await subtle.importKey('raw',key,{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const proof=await subtle.sign('HMAC',hmac,hexBytes(challenge.nonce));
 return Array.from(new Uint8Array(proof),b=>b.toString(16).padStart(2,'0')).join('');
}
async function login(name,password){
 const email=loginEmail(name);
 if(!name||!password)throw Error('Completa usuario y contraseña');
 let result=await client.auth.signInWithPassword({email,password});
 if(result.error && email!==ADMIN_EMAIL && email.endsWith('@portaluxmal.example')){
   // Primera entrada de un usuario del padrón anterior: verificar la contraseña
   // en SQL y convertirla a Auth nativo sin revelar los hashes.
   const challenge=await client.rpc('uxmal_desafio_clave',{p_email:email});
   if(challenge.error||!challenge.data)throw Error('No se pudo iniciar la activación');
   const proof=await legacyProof(password,challenge.data);
   const {data,error}=await client.rpc('uxmal_activar_clave',{p_email:email,p_password:password,p_nonce:challenge.data.nonce,p_proof:proof});
   if(error||!data?.ok)throw Error(data?.error||'Usuario o contraseña incorrectos');
   result=await client.auth.signInWithPassword({email,password});
 }
 if(result.error||!result.data?.user)throw Error('Dashboards · UXMAL: '+(result.error?.message||'Credenciales no válidas'));
 try{
  const p=await obtenerPerfil();
  try{await client.rpc('uxmal_confirmar_login');}catch{}
  return p;
 }catch(e){await logout();throw e;}
}
async function check(){
 const guest=ls.getItem('uxmal:tipoUsuario')==='INVITADO';
 if(guest){
   let d;try{d=JSON.parse(ls.getItem('uxmal:sesionActiva')||'null')?.datos;}catch{}
   if(d?.tipo==='INVITADO'&&d.nombre===ls.getItem('uxmal:usuarioPortal')){
     // Un invitado no hereda una sesión Auth previa.
     const session=await client.auth.getSession();
     if(session.data?.session)await client.auth.signOut({scope:'local'});
     ls.setItem('uxmal:adminPortal','false');ls.setItem('uxmal:permisoDashboards','false');user=null;return;
   }
 }
 if(!ls.getItem(KEY)){clear();return;}
 try{
  const {data,error}=await client.auth.getUser();
  if(error||!data?.user)throw Error('Sesión inválida');
  await obtenerPerfil();
 }catch{await logout();}
}
async function logout(){clear();try{await client.auth.signOut({scope:'local'});}finally{ls.removeItem(KEY);}}
function canAccess(path){
 if(path==='index.html'||!path)return true;
 if(path.startsWith('dashboard')||path==='master_plan_controles_internos.html')return privileged();
 if(path==='alertas de calidad.html')return !!user||ls.getItem('uxmal:tipoUsuario')==='INVITADO';
 if(path==='auditoría recibo.html'||path==='auditoria recibo.html'||path==='incidencia en recibo.html')return ['ADMIN','ANALISTA'].includes(user?.rol);
 return false;
}
async function manageUsers(body){
 if(!isAdmin())throw Error('Acceso denegado');
 const {data,error}=await client.rpc('uxmal_admin_usuarios',{p_body:body});
 if(error||!data?.ok)throw Error(data?.error||error?.message||'Operación fallida');
 return data;
}
// Activate scripts in the existing document without rewriting the HTML.
async function start() {
    const reveal = () => document.getElementById('uxmal-auth-hide')?.remove();
    try {
        await Promise.race([
            check(),
            new Promise((_, reject) => setTimeout(() => reject(new Error("Tiempo de espera de autenticación agotado")), 15000))
        ]);
        const path = decodeURIComponent(location.pathname.split('/').pop() || 'index.html').toLowerCase();
        if (!canAccess(path)) {
            location.replace('index.html');
            return;
        }
        if (document.readyState !== 'complete') {
            await new Promise(resolve => window.addEventListener('load', resolve, { once: true }));
        }
        for (const pending of document.querySelectorAll('script[data-uxmal-original-script]')) {
            const script = document.createElement('script');
            for (const attr of pending.attributes) {
                if (attr.name !== 'type' && attr.name !== 'data-uxmal-original-script') {
                    script.setAttribute(attr.name, attr.value);
                }
            }
            const type = pending.dataset.uxmalOriginalScript;
            if (type) script.type = type;
            script.async = false;
            if (script.src) {
                const optional = path === 'auditoría recibo.html' || path === 'auditoria recibo.html';
                try {
                    await new Promise((resolve, reject) => {
                        const timeout = setTimeout(() => reject(new Error('Tiempo de espera: ' + script.src)), 10000);
                        script.onload = () => { clearTimeout(timeout); resolve(); };
                        script.onerror = () => { clearTimeout(timeout); reject(new Error('No se pudo cargar ' + script.src)); };
                        pending.replaceWith(script);
                    });
                } catch (error) {
                    if (!optional) throw error;
                    script.remove();
                    console.warn('Biblioteca de auditoría no disponible:', error);
                }
            } else {
                script.textContent = pending.textContent;
                pending.replaceWith(script);
            }
        }
        document.dispatchEvent(new Event('DOMContentLoaded', { bubbles: true }));
        window.dispatchEvent(new Event('load'));
        reveal();
        window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
        window.addEventListener('storage', event => {
            if (event.key === KEY && !ls.getItem(KEY)) location.replace('index.html');
        });
    } catch (error) {
        console.error(error);
        document.body.textContent = 'No se pudo iniciar el portal. Verifica tu conexión y recarga la página.';
        reveal();
    }
}
window.UXAuth={client,operaciones,profile,isAdmin,privileged,login,logout,manageUsers,start,canAccess};
})();
