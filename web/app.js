"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const NIVELES = {
    PELIGROSO: "🚨 Peligroso: no abras ese enlace",
    SOSPECHOSO: "⚠️ Sospechoso: no lo abras ni des datos",
    SIN_SENALES: "🔎 Sin señales claras de riesgo",
    SIN_ENLACES: "ℹ️ No encontré enlaces ni teléfonos",
  };
  const CORTO = { PELIGROSO: "Peligroso", SOSPECHOSO: "Sospechoso", SIN_SENALES: "Sin señales", SIN_ENLACES: "Sin enlaces" };
  const ORIGEN = { telegram: "Telegram", web: "Panel web" };
  const CONSEJOS = {
    PELIGROSO: "No hagas clic ni instales nada. No compartas claves ni códigos. Si ya diste datos, llama a tu banco por su número oficial y cambia tus claves desde otro dispositivo.",
    SOSPECHOSO: "Ante la duda, no hagas clic ni des datos. Confirma directamente con la empresa, por su número o app oficial.",
    SIN_SENALES: "Eso no garantiza que sea seguro. Si te piden claves, códigos o dinero, desconfía.",
  };

  // ------------------------------------------------------------- revisar
  const caja = $("texto");
  caja.addEventListener("input", () => { $("contador").textContent = caja.value.length + " / 2000"; });
  caja.addEventListener("keydown", (e) => { if ((e.ctrlKey || e.metaKey) && e.key === "Enter") revisar(); });
  $("revisar").addEventListener("click", revisar);

  function llenarLista(idLista, idCaja, items) {
    const ul = $(idLista); ul.replaceChildren();
    items.forEach((t) => { const li = document.createElement("li"); li.textContent = t; ul.appendChild(li); });
    $(idCaja).hidden = items.length === 0;
  }

  const PASOS = ["Entrando desde el servidor, tú no la abres", "Siguiendo redirecciones…",
    "Buscando formularios de contraseña…", "Revisando antigüedad del dominio…", "Comparando con marcas conocidas…"];
  let relojEscaneo = null, inicioEscaneo = 0, finEscaneo = null;
  function iniciarEscaneo() {
    clearTimeout(finEscaneo); inicioEscaneo = Date.now();
    let i = 0; $("escaneo-paso").textContent = PASOS[0]; $("escaneo-titulo").textContent = "Analizando la página…";
    $("escaneo").classList.add("activo");
    clearInterval(relojEscaneo);
    relojEscaneo = setInterval(() => { i = (i + 1) % PASOS.length; $("escaneo-paso").textContent = PASOS[i]; }, 1800);
  }
  function detenerEscaneo() {
    finEscaneo = setTimeout(terminarEscaneo, Math.max(0, 2500 - (Date.now() - inicioEscaneo)));
  }
  function terminarEscaneo() {
    clearInterval(relojEscaneo); $("escaneo").classList.remove("activo");
    $("escaneo-titulo").textContent = "Escáner listo";
    $("escaneo-paso").textContent = "Pega un mensaje o enlace y pulsa Revisar";
  }

  async function revisar() {
    const texto = caja.value.trim();
    const error = $("error"); error.hidden = true;
    if (!texto) { error.textContent = "Escribe o pega un mensaje o enlace."; error.hidden = false; return; }
    const boton = $("revisar");
    boton.disabled = true; boton.textContent = "Revisando…";
    $("resultado").hidden = true; iniciarEscaneo();
    try {
      const r = await fetch("/api/analizar", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ texto }),
      });
      const datos = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(datos.error || "No pude revisar el mensaje. Intenta de nuevo.");
      mostrar(datos); if (window.guardarHistorial) window.guardarHistorial(texto, datos);
    } catch (e) {
      $("resultado").hidden = true;
      error.textContent = e.message || "Sin conexión con el servidor."; error.hidden = false;
    } finally {
      boton.disabled = false; boton.textContent = "Revisar"; detenerEscaneo();
    }
  }

  function llenarFicha(fichas) {
    const dl = $("res-ficha"); dl.replaceChildren();
    fichas.forEach((f) => {
      [["Sitio", f.sitio], ["Tipo de contenido", f.contenido], ["Archivo", f.archivo], ["Tipo de amenaza probable", f.amenaza]].forEach((par) => {
        if (!par[1]) return;
        const dt = document.createElement("dt"); dt.textContent = par[0];
        const dd = document.createElement("dd"); dd.textContent = par[1];
        dl.append(dt, dd);
      });
    });
    $("res-ficha-nota").textContent = fichas.length ? fichas[0].nota : "";
    $("res-ficha-caja").hidden = fichas.length === 0;
  }

  function llenarTelefonos(d) {
    const ul = $("res-tel"); ul.replaceChildren();
    (d.telefonos || []).forEach((t) => {
      const li = document.createElement("li");
      const num = document.createElement("strong"); num.textContent = t.numero;
      const det = document.createElement("span");
      det.textContent = " \u2014 " + [t.pais, t.tipo, t.operador ? "operador original: " + t.operador : "", t.zona].filter(Boolean).join(", ");
      li.append(num, det);
      (t.alertas || []).forEach((a) => {
        const p = document.createElement("div"); p.className = "alerta-tel"; p.textContent = "\u26A0\uFE0F " + a; li.appendChild(p);
      });
      ul.appendChild(li);
    });
    $("res-tel-nota").textContent = d.nota_telefonos || "";
    $("res-tel-caja").hidden = !(d.telefonos && d.telefonos.length);
    llenarLista("res-guia", "res-guia-caja", d.guia_extorsion || []);
  }

  (function () {
    const btn = $("adm-btn"), msg = $("adm-msg");
    if (!btn) return;
    btn.addEventListener("click", async () => {
      const clave = $("adm-clave").value, numero = $("adm-num").value.trim();
      if (!clave || !numero) { msg.textContent = "Escribe la clave y el n\u00famero."; return; }
      btn.disabled = true; msg.textContent = "Guardando\u2026";
      try {
        const r = await fetch("/api/admin/telefono", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ clave, numero }) });
        const d = await r.json().catch(() => ({}));
        msg.textContent = r.ok ? d.mensaje : (d.error || "No se pudo guardar.");
        if (r.ok) $("adm-num").value = "";
      } catch (e) { msg.textContent = "Sin conexi\u00f3n con el servidor."; }
      finally { btn.disabled = false; }
    });
  })();

  (function () {
    const btn = $("rep-btn"), msg = $("rep-msg");
    btn.addEventListener("click", async () => {
      const numero = $("rep-num").value.trim();
      if (!numero) { msg.textContent = "Escribe el n\u00famero."; return; }
      btn.disabled = true; msg.textContent = "Enviando\u2026";
      try {
        const r = await fetch("/api/reportar-telefono", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ numero }) });
        const d = await r.json().catch(() => ({}));
        msg.textContent = r.ok ? d.mensaje : (d.error || "No se pudo enviar.");
        if (r.ok) $("rep-num").value = "";
      } catch (e) { msg.textContent = "Sin conexi\u00f3n con el servidor."; }
      finally { btn.disabled = false; }
    });
  })();

  (function () {
    const btn = $("iat-btn"), est = $("iat-estado"), res = $("iat-res");
    const TXT = "\u00abAnalizar con IA\u00bb da una segunda opini\u00f3n del mensaje y sus n\u00fameros. Al pulsarlo, el texto se env\u00eda a Google Gemini.";
    let gen = 0;
    window.addEventListener("nuevo-resultado", () => { gen++; res.hidden = true; est.textContent = TXT; btn.disabled = false; });
    btn.addEventListener("click", async () => {
      const texto = caja.value.trim(); if (!texto) return;
      const mia = ++gen; btn.disabled = true; est.textContent = "La IA est\u00e1 leyendo el mensaje\u2026"; res.hidden = true;
      try {
        const r = await fetch("/api/texto-ia", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ texto }) });
        const d = await r.json().catch(() => ({}));
        if (mia !== gen) return;
        if (!r.ok) throw new Error(d.error || "No pude consultar a la IA.");
        const v = $("iat-ver"); v.textContent = ({ SEGURO: "IA: parece leg\u00edtimo", SOSPECHOSO: "IA: sospechoso", PELIGROSO: "IA: peligroso", NO_CLARO: "IA: no est\u00e1 claro" })[d.veredicto] || "IA";
        v.className = "insignia " + d.veredicto;
        $("iat-resumen").textContent = d.resumen || "";
        const ul = $("iat-motivos"); ul.replaceChildren();
        (d.motivos || []).forEach((m) => { const li = document.createElement("li"); li.textContent = m; ul.appendChild(li); });
        res.hidden = false; est.textContent = "Es una opini\u00f3n de una IA, no una garant\u00eda. Si dudas, no hagas clic ni pagues.";
      } catch (e) {
        if (mia === gen) est.textContent = e.message || "Sin conexi\u00f3n con el servidor.";
      } finally { if (mia === gen) btn.disabled = false; }
    });
  })();

  window.mostrarResultado = function (d) { return mostrar(d); };
  function mostrar(d) {
    const nivel = d.nivel;
    const ins = $("res-nivel"); ins.textContent = NIVELES[nivel] || nivel; ins.className = "insignia " + nivel;
    $("res-barra").parentElement.className = "medidor " + nivel;
    $("res-barra").style.width = Math.min(100, Math.round((d.puntaje / 12) * 100)) + "%";
    $("res-puntaje").textContent = "puntaje " + d.puntaje;
    $("res-pagina").hidden = !d.paginas_revisadas;
    const motivos = d.motivos.length ? d.motivos : ["No encontré señales claras de estafa en el texto."];
    const ul = $("res-motivos"); ul.replaceChildren();
    motivos.forEach((m) => { const li = document.createElement("li"); li.textContent = m; ul.appendChild(li); });
    llenarLista("res-enlaces", "res-enlaces-caja", d.enlaces);
    llenarLista("res-destino", "res-destino-caja", d.destinos);
    llenarFicha(d.fichas || []);
    llenarTelefonos(d);
    window.dispatchEvent(new Event("nuevo-resultado"));
    const c = $("res-consejo"); c.textContent = CONSEJOS[nivel] || ""; c.hidden = !CONSEJOS[nivel];
    $("resultado").hidden = false;
    $("resultado").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  // ---------------------------------------------------------- estadísticas
  function pintarContadores(s) {
    $("c-total").textContent = s.total;
    $("c-pel").textContent = s.niveles.PELIGROSO;
    $("c-sos").textContent = s.niveles.SOSPECHOSO;
    $("c-sin").textContent = s.niveles.SIN_SENALES + s.niveles.SIN_ENLACES;
    $("c-pag").textContent = s.paginas_revisadas;
  }

  function pintarGrafico(horas) {
    const g = $("grafico"); g.replaceChildren();
    const max = Math.max(1, ...horas.map((h) => h.total));
    horas.forEach((h) => {
      const col = document.createElement("div"); col.className = "col";
      const b = document.createElement("div"); b.className = "barra-g";
      b.style.height = Math.round((h.total / max) * 100) + "%";
      const hora = new Date(h.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      b.title = hora + ": " + h.total + " revisiones, " + h.peligrosos + " peligrosas";
      if (h.peligrosos) {
        const r = document.createElement("div"); r.className = "rojo";
        r.style.height = Math.round((h.peligrosos / h.total) * 100) + "%"; b.appendChild(r);
      }
      const e = document.createElement("small"); e.textContent = new Date(h.t).getHours();
      col.append(b, e); g.appendChild(col);
    });
  }

  function pintarSenales(lista) {
    const ol = $("senales"); ol.replaceChildren();
    lista.forEach((s) => {
      const li = document.createElement("li"); li.textContent = s.texto + " ";
      const n = document.createElement("span"); n.textContent = "×" + s.n; li.appendChild(n); ol.appendChild(li);
    });
    $("senales-vacio").hidden = lista.length > 0;
  }

  function filaFeed(e, nuevo) {
    const li = document.createElement("li"); if (nuevo) li.className = "nuevo";
    const h = document.createElement("span"); h.className = "hora";
    h.textContent = new Date(e.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    const et = document.createElement("span"); et.className = "etiqueta " + e.nivel; et.textContent = CORTO[e.nivel] || e.nivel;
    const m = document.createElement("span"); m.className = "meta";
    m.textContent = (ORIGEN[e.origen] || e.origen) + " · puntaje " + e.puntaje + (e.paginas ? " · visité " + e.paginas + " página(s)" : "");
    li.append(h, et, m); return li;
  }

  function pintarFeed(lista) {
    const ul = $("feed"); ul.replaceChildren();
    lista.forEach((e) => ul.appendChild(filaFeed(e, false)));
    $("feed-vacio").hidden = lista.length > 0;
  }

  let estado = null;
  async function cargarStats() {
    try {
      const r = await fetch("/api/stats", { cache: "no-store" });
      estado = await r.json();
      pintarContadores(estado); pintarGrafico(estado.horas); pintarSenales(estado.senales); pintarFeed(estado.recientes);
    } catch (_) { /* se reintenta solo */ }
  }

  let temporizador = null;
  function alLlegarEvento(e) {
    if (estado) {
      estado.total++; estado.niveles[e.nivel] = (estado.niveles[e.nivel] || 0) + 1;
      estado.paginas_revisadas += e.paginas || 0; pintarContadores(estado);
    }
    const ul = $("feed"); ul.prepend(filaFeed(e, true));
    while (ul.children.length > 15) ul.lastChild.remove();
    $("feed-vacio").hidden = true;
    clearTimeout(temporizador); temporizador = setTimeout(cargarStats, 1200); // refresca gráfico y señales
  }

  // ------------------------------------------------------------ tiempo real
  function estadoVivo(on, texto) {
    $("vivo").classList.toggle("on", on); $("vivo-texto").textContent = texto;
  }
  function conectar() {
    if (!("EventSource" in window)) { estadoVivo(false, "Actualizando cada 20 s"); setInterval(cargarStats, 20000); return; }
    const fuente = new EventSource("/api/eventos");
    fuente.onopen = () => estadoVivo(true, "En vivo");
    fuente.onerror = () => estadoVivo(false, "Reconectando…");
    fuente.addEventListener("analisis", (m) => { try { alLlegarEvento(JSON.parse(m.data)); } catch (_) {} });
  }

  cargarStats(); conectar();
  setInterval(cargarStats, 60000);
})();

(function () {
  const b = document.getElementById("tema"), r = document.documentElement;
  function pintar() { b.textContent = r.dataset.tema === "oscuro" ? "☀️ Claro" : "🌙 Oscuro"; }
  b.addEventListener("click", () => {
    if (r.dataset.tema === "oscuro") delete r.dataset.tema; else r.dataset.tema = "oscuro";
    try { localStorage.setItem("tema", r.dataset.tema || "claro"); } catch (e) {}
    pintar();
  });
  pintar();
})();

(function () {
  const b = document.getElementById("limpiar"), caja = document.getElementById("texto");
  b.addEventListener("click", () => {
    if (document.getElementById("revisar").disabled) return;
    caja.value = ""; caja.dispatchEvent(new Event("input"));
    caja.focus();
  });
})();

(function () {
  const CLAVE = "historial", MAX = 50;
  const CORTO = { PELIGROSO: "Peligroso", SOSPECHOSO: "Sospechoso", SIN_SENALES: "Sin se\u00f1ales", SIN_ENLACES: "Sin enlaces" };
  function leer() { try { return JSON.parse(localStorage.getItem(CLAVE) || "[]"); } catch (e) { return []; } }
  function escribir(l) { try { localStorage.setItem(CLAVE, JSON.stringify(l)); } catch (e) {} }
  function verDetalle(e) {
    const d = e.datos || {
      nivel: e.nivel, puntaje: e.puntaje, destinos: [], fichas: [], paginas_revisadas: 0,
      enlaces: e.nivel === "SIN_ENLACES" ? [] : [e.texto],
      motivos: ["Esta revisi\u00f3n es anterior a la actualizaci\u00f3n y no guard\u00f3 los detalles. Vuelve a revisar el mensaje para verlos."],
    };
    if (window.mostrarResultado) window.mostrarResultado(d);
    document.getElementById("resultado").scrollIntoView({ behavior: "smooth", block: "start" });
  }
  function apagar(s) { return s.replace(/https?:\/\//gi, (m) => m.replace("tt", "xx")).replace(/\./g, "[.]"); }
  function pintar() {
    const lista = leer(), ul = document.getElementById("historial"); ul.replaceChildren();
    lista.forEach((e) => {
      const li = document.createElement("li");
      const h = document.createElement("span"); h.className = "hora";
      h.textContent = new Date(e.t).toLocaleString([], { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
      const et = document.createElement("span"); et.className = "etiqueta " + e.nivel; et.textContent = CORTO[e.nivel] || e.nivel;
      const tx = document.createElement("span"); tx.className = "texto-h"; tx.textContent = e.texto;
      const m = document.createElement("span"); m.className = "meta"; m.textContent = "puntaje " + e.puntaje;
      li.className = "clic"; li.tabIndex = 0; li.setAttribute("role", "button");
      li.setAttribute("aria-label", "Ver el detalle de esta revisi\u00f3n");
      const abrir = () => verDetalle(e);
      li.addEventListener("click", abrir);
      li.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); abrir(); } });
      const ver = document.createElement("span"); ver.className = "ver"; ver.textContent = "Ver detalle \u203a";
      li.append(h, et, tx, m, ver); ul.append(li);
    });
    document.getElementById("hist-vacio").hidden = lista.length > 0;
    document.getElementById("borrar-hist").hidden = lista.length === 0;
  }
  window.guardarHistorial = function (texto, d) {
    const muestra = (d.enlaces && d.enlaces[0]) || apagar(texto.slice(0, 80));
    const lista = leer(); lista.unshift({ t: Date.now(), nivel: d.nivel, puntaje: d.puntaje, texto: muestra, datos: d });
    escribir(lista.slice(0, MAX)); pintar();
  };
  document.getElementById("borrar-hist").addEventListener("click", () => { escribir([]); pintar(); });
  pintar();
})();

(function () {
  const b = document.getElementById("pegar"), caja = document.getElementById("texto");
  const error = document.getElementById("error");
  function aviso(msg) { error.textContent = msg; error.hidden = false; caja.focus(); }
  b.addEventListener("click", async () => {
    const revisar = document.getElementById("revisar");
    if (revisar.disabled) return;
    error.hidden = true;
    let texto = "";
    try {
      texto = (await navigator.clipboard.readText()) || "";
    } catch (e) {
      aviso("No pude leer el portapapeles. Permite el acceso cuando el navegador lo pida, o pega el texto con Ctrl + V.");
      return;
    }
    texto = texto.trim().slice(0, 2000);
    if (!texto) { aviso("El portapapeles est\u00e1 vac\u00edo. Copia primero el mensaje o el enlace."); return; }
    caja.value = texto; caja.dispatchEvent(new Event("input"));
    revisar.click();
  });
})();

(function () {
  const BASE = "https://cdn.jsdelivr.net/npm/tesseract.js@7.0.0/dist/";
  const CORE = "https://cdn.jsdelivr.net/npm/tesseract.js-core@7.0.0/";
  const LANG = "https://cdn.jsdelivr.net/npm/@tesseract.js-data/spa@1.0.0/4.0.0_best_int";
  const zona = document.getElementById("captura"), entrada = document.getElementById("archivo");
  const estado = document.getElementById("cap-estado"), vista = document.getElementById("cap-vista");
  const caja = document.getElementById("texto"), revisar = document.getElementById("revisar");
  let trabajador = null, ocupado = false, urlVista = "";

  function decir(t, esError) {
    estado.textContent = t; estado.hidden = !t;
    estado.className = "chico" + (esError ? " cap-error" : "");
  }
  function cargarScript(src) {
    return new Promise((ok, fallo) => {
      if (window.Tesseract) return ok();
      const s = document.createElement("script"); s.src = src; s.onload = ok;
      s.onerror = () => fallo(new Error("script")); document.head.appendChild(s);
    });
  }
  async function obtenerTrabajador() {
    if (trabajador) return trabajador;
    decir("Preparando el lector de texto (la primera vez descarga unos MB)\u2026");
    await cargarScript(BASE + "tesseract.min.js");
    trabajador = await window.Tesseract.createWorker("spa", 1, {
      workerPath: BASE + "worker.min.js", corePath: CORE, langPath: LANG,
      logger: (m) => { if (m.status === "recognizing text") decir("Leyendo la captura\u2026 " + Math.round(m.progress * 100) + " %"); },
    });
    return trabajador;
  }
  function prepararImagen(img) {
    const esc = Math.min(1, 2200 / Math.max(img.naturalWidth, img.naturalHeight));
    const c = document.createElement("canvas");
    c.width = Math.round(img.naturalWidth * esc); c.height = Math.round(img.naturalHeight * esc);
    const g = c.getContext("2d", { willReadFrequently: true }); g.drawImage(img, 0, 0, c.width, c.height);
    const d = g.getImageData(0, 0, c.width, c.height), p = d.data; let suma = 0, n = 0;
    for (let i = 0; i < p.length; i += 16) { suma += 0.299 * p[i] + 0.587 * p[i + 1] + 0.114 * p[i + 2]; n++; }
    if (suma / n < 110) {  // capturas con tema oscuro: se invierten para que el lector las entienda mejor
      for (let i = 0; i < p.length; i += 4) { p[i] = 255 - p[i]; p[i + 1] = 255 - p[i + 1]; p[i + 2] = 255 - p[i + 2]; }
      g.putImageData(d, 0, 0);
    }
    return c;
  }
  async function procesar(archivo) {
    if (ocupado) return;
    if (!archivo || !archivo.type.startsWith("image/")) { decir("Elige una imagen (JPG, PNG o WebP).", true); return; }
    if (archivo.size > 12 * 1024 * 1024) { decir("La imagen pesa demasiado (m\u00e1ximo 12 MB).", true); return; }
    ocupado = true; zona.classList.add("leyendo");
    try {
      if (urlVista) URL.revokeObjectURL(urlVista);
      urlVista = URL.createObjectURL(archivo); vista.src = urlVista; vista.hidden = false;
      const img = new Image(); img.src = urlVista; await img.decode();
      window.dispatchEvent(new CustomEvent("captura", { detail: img }));
      const lector = await obtenerTrabajador();
      decir("Leyendo la captura\u2026");
      const r = await lector.recognize(prepararImagen(img));
      const texto = (r.data.text || "").replace(/\u00a0/g, " ").replace(/[ \t]+\n/g, "\n").replace(/\n{3,}/g, "\n\n").trim().slice(0, 2000);
      if (texto.length < 3) { decir("No encontr\u00e9 texto en la imagen. Prueba con una captura m\u00e1s n\u00edtida.", true); return; }
      caja.value = texto; caja.dispatchEvent(new Event("input"));
      decir("Le\u00ed " + texto.length + " caracteres. Revisa que los enlaces se hayan le\u00eddo bien; puedes corregirlos en la caja.");
      revisar.click();
    } catch (e) {
      decir("No pude leer la captura. Revisa tu conexi\u00f3n e int\u00e9ntalo de nuevo, o escribe el texto a mano.", true);
    } finally { ocupado = false; zona.classList.remove("leyendo"); }
  }
  zona.addEventListener("click", () => { if (!ocupado) entrada.click(); });
  zona.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); if (!ocupado) entrada.click(); }
  });
  entrada.addEventListener("click", (e) => e.stopPropagation());
  entrada.addEventListener("change", () => { const f = entrada.files[0]; entrada.value = ""; procesar(f); });
  ["dragenter", "dragover"].forEach((t) => zona.addEventListener(t, (e) => { e.preventDefault(); zona.classList.add("sobre"); }));
  ["dragleave", "drop"].forEach((t) => zona.addEventListener(t, (e) => { e.preventDefault(); zona.classList.remove("sobre"); }));
  zona.addEventListener("drop", (e) => procesar(e.dataTransfer.files[0]));
  window.addEventListener("dragover", (e) => e.preventDefault());
  window.addEventListener("drop", (e) => e.preventDefault());
  document.addEventListener("paste", (e) => {
    const f = Array.from((e.clipboardData && e.clipboardData.files) || []).find((x) => x.type.startsWith("image/"));
    if (f) { e.preventDefault(); procesar(f); }
  });
})();

(function () {
  const caja = document.getElementById("ia"), btn = document.getElementById("ia-btn");
  const res = document.getElementById("ia-res"), estado = document.getElementById("cap-estado");
  const texto = document.getElementById("texto"), revisar = document.getElementById("revisar");
  const botonEnl = document.getElementById("ia-revisar");
  const ETIQ = { SEGURO: "Parece leg\u00edtimo", SOSPECHOSO: "Sospechoso", PELIGROSO: "Peligroso", NO_CLARO: "No se puede saber" };
  let b64 = "", enlaces = [], ocupado = false, gen = 0;

  function apagar(s) { return s.replace(/https?:\/\//gi, (m) => m.replace("tt", "xx")).replace(/\./g, "[.]"); }
  function decir(t, esError) { estado.textContent = t; estado.hidden = !t; estado.className = "chico" + (esError ? " cap-error" : ""); }
  function lista(id, items, apagado) {
    const ul = document.getElementById(id); ul.replaceChildren();
    items.forEach((x) => { const li = document.createElement("li"); li.textContent = apagado ? apagar(x) : x; ul.appendChild(li); });
  }

  window.addEventListener("captura", (e) => {
    const img = e.detail, esc = Math.min(1, 1600 / Math.max(img.naturalWidth, img.naturalHeight));
    const c = document.createElement("canvas");
    c.width = Math.round(img.naturalWidth * esc); c.height = Math.round(img.naturalHeight * esc);
    const g = c.getContext("2d"); g.fillStyle = "#fff"; g.fillRect(0, 0, c.width, c.height); g.drawImage(img, 0, 0, c.width, c.height);
    b64 = c.toDataURL("image/jpeg", 0.82).split(",")[1];
    res.hidden = true; caja.hidden = false; btn.disabled = false;
  });

  btn.addEventListener("click", async () => {
    if (ocupado || !b64) return;
    const miGen = gen;
    ocupado = true; btn.disabled = true; btn.textContent = "Analizando\u2026"; res.hidden = true;
    try {
      const r = await fetch("/api/imagen", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ imagen: b64 }) });
      const d = await r.json().catch(() => ({}));
      if (miGen !== gen) return;
      if (!r.ok) { decir(d.error || "No pude analizar la imagen con IA.", true); return; }
      const v = document.getElementById("ia-ver"); v.textContent = ETIQ[d.veredicto] || d.veredicto; v.className = "insignia " + d.veredicto;
      document.getElementById("ia-resumen").textContent = d.resumen || "";
      lista("ia-motivos", d.motivos || [], false);
      const todo = (d.enlaces || []).concat(d.telefonos || []);
      lista("ia-enl", todo, true); document.getElementById("ia-enl-t").hidden = !todo.length;
      enlaces = d.enlaces || []; botonEnl.hidden = !enlaces.length;
      res.hidden = false; decir("");
    } catch (e) {
      decir("No pude comunicarme con el servidor. Revisa tu conexi\u00f3n.", true);
    } finally { ocupado = false; btn.disabled = false; btn.textContent = "Analizar con IA"; }
  });

  document.getElementById("ia-quitar").addEventListener("click", () => {
    if (document.getElementById("captura").classList.contains("leyendo")) return;
    gen++; b64 = ""; enlaces = [];
    const vista = document.getElementById("cap-vista");
    if (vista.src.startsWith("blob:")) URL.revokeObjectURL(vista.src);
    vista.removeAttribute("src"); vista.hidden = true;
    res.hidden = true; caja.hidden = true; decir("");
  });

  botonEnl.addEventListener("click", () => {
    texto.value = enlaces.join("\n"); texto.dispatchEvent(new Event("input")); revisar.click();
  });
})();
