(() => {
'use strict';
const KEY='portaluxmal-auth-v1', ADMIN='ccc41588-77d7-4c1b-ac6e-19648397dc36';
const client=supabase.createClient('https://gfjvrtimzymsdnrcrlmu.supabase.co','sb_publishable_rm15A8CIEQfkhWeeQlLOBQ_R1YOA9Cm',{auth:{storageKey:KEY,persistSession:true,autoRefreshToken:true,detectSessionInUrl:false}});
const ls=localStorage; let user=null;
const operators=['ANGEL MORENO','ARIADNA ROSAS','EDUARDO NAVA','MANUEL CHAGALA','COORDINADOR A','COORDINADOR B','COORDINADOR C','COORDINADOR D'];
const isAdmin=()=>user?.id===ADMIN&&user?.app_metadata?.portal_role==='admin';
const privileged=()=>!!(isAdmin()||user?.app_metadata?.portal_role==='visualizador');
function profile(){if(!privileged())return null;return {nombre:isAdmin()?'Felix Montoya':String(user.user_metadata?.nombre||user.email.split('@')[0].replace(/\./g,' ').toUpperCase()),admin:isAdmin(),rol:isAdmin()?'ADMIN':'VISUALIZADOR',cuadrilla:isAdmin()?'ADMIN':'VISUALIZADOR',area:'CALIDAD'};}
function clear(){for(const k of ['usuarioPortal','adminPortal','permisoDashboards','sesionActiva','tipoUsuario'])ls.removeItem(k);user=null;}
function valid(u){return u&&(!u.banned_until||Date.parse(u.banned_until)<=Date.now())&&((u.id===ADMIN&&u.app_metadata?.portal_role==='admin')||u.app_metadata?.portal_role==='visualizador');}
function sync(){const p=profile();let old={};try{old=JSON.parse(ls.getItem('sesionActiva')||'{}').datos||{};}catch{}ls.setItem('usuarioPortal',p.nombre);ls.setItem('adminPortal',String(p.admin));ls.setItem('permisoDashboards','true');ls.removeItem('tipoUsuario');ls.setItem('sesionActiva',JSON.stringify({datos:{...p,turno:old.nombre===p.nombre?old.turno||'MIXTO':'MIXTO',fecha:old.nombre===p.nombre?old.fecha||'':new Date().toLocaleDateString('es-MX')},inicio:Date.now()}));}
async function logout(){clear();try{await client.auth.signOut({scope:'local'});}finally{ls.removeItem(KEY);}}
async function login(name,password){const email=name.includes('@')?name.trim().toLowerCase():name.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]+/g,'.').replace(/^\.+|\.+$/g,'').slice(0,60).replace(/\.+$/g,'')+'@portaluxmal.example';const {data,error}=await client.auth.signInWithPassword({email,password});if(error||!valid(data.user)){if(!error)await logout();throw Error('Acceso denegado');}user=data.user;sync();return profile();}
async function check(){if(ls.getItem(KEY)){try{const {data,error}=await client.auth.getUser();if(error||!valid(data.user))throw Error();user=data.user;sync();return;}catch{clear();ls.removeItem(KEY);}}ls.setItem('adminPortal','false');ls.setItem('permisoDashboards','false');let d;try{d=JSON.parse(ls.getItem('sesionActiva')||'null')?.datos;}catch{}const n=ls.getItem('usuarioPortal');if(!n||d?.nombre!==n||(!operators.includes(n)&&!(ls.getItem('tipoUsuario')==='INVITADO'&&d?.tipo==='INVITADO')))clear();}
function canAccess(path){if(path==='index.html'||!path)return true;if(path.startsWith('dashboard')||path==='master_plan_controles_internos.html')return privileged();if(isAdmin())return true;if(privileged())return path==='alertas de calidad.html';const n=ls.getItem('usuarioPortal');if(path==='alertas de calidad.html')return !!n;if(path==='auditoría recibo.html'||path==='auditoria recibo.html'||path==='incidencia en recibo.html')return operators.slice(0,4).includes(n);return false;}
async function manageUsers(body){if(!isAdmin())throw Error('Acceso denegado');const {data,error}=await client.functions.invoke('uxmal-admin-users',{body});if(error||!data?.ok)throw Error(data?.error||error?.message||'Operación fallida');return data;}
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
window.UXAuth={client,profile,isAdmin,privileged,login,logout,manageUsers,start,canAccess};
})();
