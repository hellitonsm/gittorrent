import type { Commit, Repository, State } from "./types";
import { PRIVATE_MEDIA } from "../secret";

const app = document.querySelector<HTMLDivElement>("#app")!;
const dialog = document.querySelector<HTMLDialogElement>("#dialog")!;
const toastElement = document.querySelector<HTMLDivElement>("#toast")!;
let state: State;
let filter = "all", query = "", busy = false, menuOpen = false;
let history: { id: string; commits: Commit[]; truncated: boolean } | null = null;
let historyRequest = 0;
let toastTimer: ReturnType<typeof setTimeout>;
let dialogRecovery: Uint8Array | undefined;
let pageGeneration = 0;
const secretEncoder = new TextEncoder();
const wordDecoder = new TextDecoder();
const e = (value: unknown) => String(value ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const short = (s?: string | null) => s ? s.slice(0, 9) : "Sem commit";
const count = (repo: Repository) => Object.keys(repo.latest?.files ?? {}).length;
const date = (seconds?: number) => seconds ? new Intl.DateTimeFormat("pt-BR", { dateStyle: "medium" }).format(seconds * 1000) : "Ainda sem commits";
const time = (ms: number) => new Date(ms).toLocaleTimeString("pt-BR");
const paths: Record<string, string> = {
  branch: '<path d="M6 3v12m0-7h7a5 5 0 0 0 5-5"/><circle cx="6" cy="3" r="2"/><circle cx="6" cy="19" r="2"/><circle cx="18" cy="3" r="2"/>',
  repo: '<path d="M5 3h14v18H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2Z"/><path d="M3 17h16M7 7h6M7 10h4"/>',
  grid: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
  code: '<path d="m8 7-5 5 5 5m8-10 5 5-5 5M14 4l-4 16"/>',
  fork: '<path d="M6 5v3a6 6 0 0 0 6 6m6-9v3a6 6 0 0 1-6 6v5"/><circle cx="6" cy="3" r="2"/><circle cx="18" cy="3" r="2"/><circle cx="12" cy="21" r="2"/>',
  key: '<circle cx="8" cy="8" r="5"/><path d="m12 12 9 9m-5-5 3-3m0 6 3-3"/>',
  network: '<circle cx="12" cy="5" r="3"/><circle cx="5" cy="19" r="3"/><circle cx="19" cy="19" r="3"/><path d="m10 8-4 8m8-8 4 8M8 19h8"/>',
  settings: '<path d="m9 3-1 3-3 1v4l-2 1 2 3v3l4 1 1 2h4l1-2 4-1v-3l2-3-2-1V7l-3-1-1-3Z"/><circle cx="12" cy="12" r="3"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  folder: '<path d="M3 5h6l2 2h10v13H3Z"/>',
  file: '<path d="M5 3h9l5 5v13H5Z"/><path d="M14 3v6h5"/>',
  search: '<circle cx="10" cy="10" r="6"/><path d="m15 15 6 6"/>',
  commit: '<circle cx="12" cy="12" r="5"/><path d="M2 12h5m10 0h5"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  pr: '<circle cx="6" cy="4" r="2"/><circle cx="6" cy="20" r="2"/><circle cx="18" cy="20" r="2"/><path d="M6 6v12m12 0v-7a7 7 0 0 0-7-7m3-3-3 3 3 3"/>',
  activity: '<path d="M2 12h5l3-8 4 16 3-8h5"/>',
  check: '<path d="m5 12 4 4L19 6"/>',
  shield: '<path d="m12 3 8 3v6c0 5-8 9-8 9s-8-4-8-9V6Z"/><path d="m8 12 3 3 5-6"/>',
  copy: '<rect x="8" y="8" width="13" height="13" rx="2"/><path d="M16 8V3H3v13h5"/>',
  refresh: '<path d="M20 8a9 9 0 1 0 0 8M20 3v6h-6"/>',
  close: '<path d="m6 6 12 12M6 18 18 6"/>',
  play: '<path d="m8 4 12 8-12 8Z"/>',
  stop: '<rect x="5" y="5" width="14" height="14" rx="2"/>',
  chevron: '<path d="m9 5 7 7-7 7"/>',
  menu: '<path d="M3 6h18M3 12h18M3 18h18"/>',
  terminal: '<path d="m4 6 5 6-5 6m8 0h8"/>',
};
const icon = (name: string, cls = "") => `<svg class="icon ${cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths[name] ?? paths.repo}</svg>`;
const button = (action: string, label: string, symbol?: string, cls = "") => `<button type="button" class="button ${cls}" data-action="${action}">${symbol ? icon(symbol) : ""}${label}</button>`;
const badge = (text: string, cls = "") => `<span class="badge ${cls}">${text}</span>`;
const empty = (title: string, detail: string, symbol = "repo") => `<div class="empty"><span class="empty-icon">${icon(symbol)}</span><h2>${title}</h2><p>${detail}</p></div>`;
const route = () => {
  const parts = location.hash.slice(1).split("/");
  return { id: parts[0] === "repo" ? parts[1] : "", tab: parts[2] || "code", file: decodeURIComponent(parts.slice(3).join("/")) };
};
const selected = () => state?.repositories.find(r => r.id === route().id);
const repoHref = (repo: Repository, tab = "code", file = "") => `#repo/${repo.id}/${tab}${file ? "/" + encodeURIComponent(file) : ""}`;

function toast(message: string, error = false) {
  clearTimeout(toastTimer);
  toastElement.textContent = message;
  toastElement.className = `visible ${error ? "error" : ""}`;
  toastTimer = setTimeout(() => { toastElement.className = ""; }, error ? 9000 : 5000);
}

async function api<T = Record<string, unknown>>(path: string, body?: object): Promise<T> {
  const payload = body === undefined ? undefined : new TextEncoder().encode(JSON.stringify(body));
  try {
    const response = await fetch(path, payload === undefined ? { cache: "no-store" } : {
      method: "POST", headers: { "Content-Type": "application/json", "X-CSRF-Token": state.csrf }, body: payload,
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Não foi possível concluir a operação.");
    return data;
  } finally { payload?.fill(0); }
}

async function privatePost(path: string, payload = new Uint8Array()) {
  try {
    const response = await fetch(path, {
      method: "POST", cache: "no-store", redirect: "error",
      headers: { "Content-Type": PRIVATE_MEDIA, "X-CSRF-Token": state.csrf }, body: payload,
    });
    if (!response.ok) throw new Error((await response.json()).error || "Não foi possível concluir a operação.");
    return response;
  } finally { payload.fill(0); }
}

async function refresh(renderPage = true) {
  const next = await api<State>("/api/state");
  const changed = JSON.stringify(next) !== JSON.stringify(state);
  state = next;
  if (renderPage || changed) render();
}

async function work<T>(operation: () => Promise<T>): Promise<T | undefined> {
  if (busy) return;
  busy = true;
  document.body.classList.add("working");
  dialog.querySelectorAll<HTMLButtonElement>('button[type="submit"]').forEach(b => { b.disabled = true; });
  try { return await operation(); }
  catch (error) {
    const message = (error as Error).message;
    const field = dialog.querySelector<HTMLElement>(".form-error");
    if (dialog.open && field) { field.textContent = message; field.hidden = false; } else toast(message, true);
  } finally {
    busy = false;
    document.body.classList.remove("working");
    dialog.querySelectorAll<HTMLButtonElement>('button[type="submit"]').forEach(b => { b.disabled = false; });
  }
}

function nav(action: string, title: string, symbol: string, active = false, suffix = "") {
  return `<button class="nav-item ${active ? "active" : ""}" data-action="${action}" ${active ? 'aria-current="page"' : ""}>${icon(symbol)}<span>${title}</span>${suffix}</button>`;
}

function render() {
  const current = selected();
  const profile = state.profile;
  const identity = profile?.exists ? profile.unlocked ? "Identidade disponível" : "Identidade bloqueada" : "Configure sua identidade";
  const focusSearch = document.activeElement?.id === "global-search";
  const cursor = focusSearch ? (document.activeElement as HTMLInputElement).selectionStart : 0;
  document.title = `${current?.name ?? "Repositórios"} · GitTorrent`;
  app.innerHTML = `<div class="layout ${menuOpen ? "menu-open" : ""}">
    <aside class="sidebar" aria-label="Navegação principal">
      <a href="#" class="brand"><span class="brand-icon">${icon("branch")}</span><span>GitTorrent<span class="brand-sub">CÓDIGO SEM FRONTEIRAS</span></span></a>
      <div class="workspace-label">WORKSPACE LOCAL ${badge("Bun", "bun")}</div>
      <nav>${nav("all", "Repositórios", "repo", !current && filter === "all", `<span class="nav-count">${state.repositories.length}</span>`)}${nav("local", "Meus projetos", "grid", !current && filter === "local")}${nav("forks", "Meus forks", "fork", !current && filter === "forks")}</nav>
      <div class="side-section"><span>SEUS PROJETOS</span><button class="icon-button" data-action="new" aria-label="Novo repositório">${icon("plus")}</button></div>
      <div class="project-list">${state.repositories.length ? state.repositories.map(r => `<a href="${repoHref(r)}" class="project-link ${current?.id === r.id ? "selected" : ""}">${icon(r.status?.upstream ? "fork" : "repo")}<span>${e(r.name)}</span></a>`).join("") : '<p class="side-hint">Seus repositórios aparecerão aqui.</p>'}</div>
      <div class="side-bottom"><nav>${nav("network", "Rede DHT", "network")}${nav("identity", "Identidade e chave", "key")}${nav("settings", "Configurações", "settings")}</nav>
      <div class="node-card"><span class="status-dot ${state.node.running ? "online" : ""}"></span><div><strong>${state.node.running ? "Nó em execução" : "Nó DHT parado"}</strong><span>${state.node.running ? "Distribuindo código na rede" : "Pronto para conectar"}</span></div>${icon("network")}</div>
      <button class="identity-card" data-action="identity"><span class="avatar">${icon("key")}</span><span><strong>Identidade local</strong><small>${identity}</small></span>${icon("chevron")}</button></div>
    </aside>
    <div class="main-column"><header class="topbar"><button class="icon-button mobile-menu" data-action="menu" aria-label="Alternar navegação">${icon("menu")}</button><div class="breadcrumbs"><span>Workspace</span>${icon("chevron")}<strong>${e(current?.name ?? "Repositórios")}</strong></div>
      <label class="search">${icon("search")}<input id="global-search" type="search" placeholder="Buscar repositórios…" aria-label="Buscar repositórios" value="${e(query)}"><kbd>/</kbd></label>
      <button class="icon-button" data-action="refresh" aria-label="Atualizar dados">${icon("refresh")}</button><button class="top-avatar" data-action="identity" aria-label="Sua identidade">${icon("key")}</button>
    </header>
    <main id="main" tabindex="-1">${current ? repositoryPage(current) : dashboard()}</main>
    <footer><span>${icon("branch")} GitTorrent <span class="footer-divider">/</span> Seu código. Sua rede.</span><span>${icon("shield")} Ed25519 <span class="footer-divider">·</span> Protocolo v2 <span class="footer-divider">·</span> Local</span></footer></div></div>`;
  if (focusSearch) { const input = document.querySelector<HTMLInputElement>("#global-search")!; input.focus(); try { input.setSelectionRange(cursor, cursor); } catch { /* Search input on some browsers. */ } }
}

function dashboard() {
  const repos = state.repositories.filter(r => (filter !== "forks" || r.status?.upstream) && (filter !== "local" || !r.status?.upstream) && `${r.name} ${r.path} ${r.status?.address ?? ""}`.toLocaleLowerCase().includes(query.toLocaleLowerCase()));
  const totalFiles = state.repositories.reduce((n, r) => n + count(r), 0);
  const forks = state.repositories.filter(r => r.status?.upstream).length;
  return `<section class="page-heading"><div><div class="eyebrow">SEU ESPAÇO DE DESENVOLVIMENTO</div><h1>Repositórios</h1><p>Seu código versionado, assinado e conectado à rede.</p></div><div class="actions">${button("open", "Abrir pasta", "folder")}${button("new", "Novo repositório", "plus", "primary")}</div></section>
    ${state.profileError ? `<div class="notice danger">${icon("key")}<div><strong>Não foi possível acessar a identidade</strong><p>${e(state.profileError)}</p></div></div>` : !state.profile?.exists ? `<div class="notice">${icon("shield")}<div><strong>Uma identidade. Todos os seus projetos.</strong><p>Configure sua chave local para assinar commits e colaborar com outros desenvolvedores.</p></div>${button("identity", "Configurar identidade")}</div>` : ""}
    <section class="stats" aria-label="Resumo dos repositórios"><div class="stat">${icon("repo")}<div><span>Repositórios locais</span><strong>${state.repositories.length}<small>projetos no workspace</small></strong></div></div><div class="stat">${icon("fork")}<div><span>Forks</span><strong>${forks}<small>conectados à sua origem</small></strong></div></div><div class="stat">${icon("file")}<div><span>Arquivos versionados</span><strong>${totalFiles}<small>nos snapshots atuais</small></strong></div></div></section>
    <div class="list-toolbar"><div class="filter-tabs" aria-label="Filtrar repositórios">${[ ["all", "Todos"], ["local", "Meus projetos"], ["forks", "Forks"] ].map(([id, title]) => `<button data-action="${id}" class="${filter === id ? "active" : ""}">${title}${id === "all" ? `<span>${state.repositories.length}</span>` : ""}</button>`).join("")}</div><span class="subtle">${repos.length} ${repos.length === 1 ? "repositório" : "repositórios"}</span></div>
    <section class="repo-list">${repos.length ? repos.map(r => `<article class="repo-row"><div class="repo-row-icon">${icon(r.status?.upstream ? "fork" : "repo")}</div><div class="repo-row-main"><div class="repo-row-title"><a href="${repoHref(r)}">${e(r.name)}</a>${badge(r.error ? "Indisponível" : r.status?.upstream ? "Fork" : "Local")}${r.status?.origin_verified ? `<span class="verified" title="Declaração de origem presente">${icon("shield")}</span>` : ""}</div><p>${e(r.error || r.latest?.message || "Seu próximo projeto começa com o primeiro commit.")}</p><div class="repo-meta"><span>${icon("file")}${count(r)} arquivos</span><span>${icon("commit")}<code>${short(r.status?.head)}</code></span><span>${icon("clock")}${date(r.latest?.timestamp)}</span></div></div><a href="${repoHref(r)}" class="icon-button" aria-label="Abrir ${e(r.name)}">${icon("chevron")}</a></article>`).join("") : `<div class="empty-state">${empty(query ? "Nenhum resultado encontrado" : filter === "forks" ? "Sua próxima contribuição começa aqui" : "Um novo lugar para o seu código", query ? "Tente buscar por outro nome ou caminho de repositório." : filter === "forks" ? "Crie um fork de um projeto para começar a colaborar." : "Crie um projeto ou abra um repositório GitTorrent existente nesta máquina.")}<div class="actions">${button(filter === "forks" ? "fork" : "new", filter === "forks" ? "Criar fork" : "Criar repositório", "plus", "primary")}${button("open", "Abrir existente", "folder")}</div></div>`}</section>
    <section class="workspace-note"><span class="note-icon">${icon("network")}</span><div><h3>Distribuído por natureza.</h3><p>Seus repositórios ficam nesta máquina. Inicie um nó DHT para distribuir os commits assinados pela rede P2P.</p></div>${button("network", "Conhecer a rede", "network", "ghost")}</section>`;
}

function repositoryPage(repo: Repository) {
  const { tab } = route();
  const running = state.node.running && state.node.repoId === repo.id;
  const tabs = [["code", "Código", "code"], ["commits", "Commits", "commit"], ["activity", "Atividade", "activity"], ["about", "Informações", "repo"]];
  return `<section class="repo-heading"><div class="repo-title">${icon(repo.status?.upstream ? "fork" : "repo")}<a href="#">local</a><span>/</span><h1>${e(repo.name)}</h1>${badge(repo.status?.upstream ? "Fork" : "Local")}</div><div class="actions">${button("fork", "Fork", "fork")}${button("pr", "Criar PR", "pr")}${button(running ? "stop" : "seed", running ? "Parar nó" : "Semear", running ? "stop" : "network")}</div></section>
    ${repo.status?.upstream ? `<p class="fork-source">${icon("fork")} Fork de <code>${e(repo.status.upstream)}</code></p>` : ""}
    <nav class="repo-tabs" aria-label="Seções do repositório">${tabs.map(([id, label, symbol]) => `<a class="${tab === id ? "active" : ""}" href="${repoHref(repo, id)}" ${tab === id ? 'aria-current="page"' : ""}>${icon(symbol)}${label}${id === "code" ? `<span>${count(repo)}</span>` : ""}</a>`).join("")}</nav>
    ${repo.error ? `<div class="notice danger">${icon("repo")}<div><strong>Repositório indisponível</strong><p>${e(repo.error)}</p></div>${button("forget", "Remover da lista")}</div>` : tab === "commits" ? historyPage(repo) : tab === "activity" ? activityPage() : tab === "about" ? aboutPage(repo) : codePage(repo)}`;
}

function codePage(repo: Repository) {
  const files = repo.latest?.files ?? {};
  const file = route().file;
  const isFile = Object.hasOwn(files, file);
  const prefix = file && !isFile ? file.replace(/\/$/, "") + "/" : "";
  const entries = new Map<string, boolean>();
  for (const name of Object.keys(files)) {
    if (!name.startsWith(prefix)) continue;
    const rest = name.slice(prefix.length);
    const part = rest.split("/")[0];
    if (part) entries.set(part, rest.includes("/") || entries.get(part) || false);
  }
  const list = [...entries].sort((a, b) => Number(b[1]) - Number(a[1]) || a[0].localeCompare(b[0]));
  const readme = Object.keys(files).find(name => name.toLowerCase() === `${prefix}readme.md`);
  return `<div class="repo-content"><div class="code-column"><div class="code-toolbar"><span class="snapshot">${icon("branch")} Snapshot <code>HEAD</code></span><span class="subtle">${icon("commit")} ${short(repo.status?.head)}</span><div class="spacer"></div>${button("commit", "Fazer commit", "plus", "primary")}</div>
      ${file ? `<div class="file-breadcrumb"><a href="${repoHref(repo)}">${e(repo.name)}</a>${file.split("/").map((part, i, all) => `${icon("chevron")}<a href="${repoHref(repo, "code", all.slice(0, i + 1).join("/"))}">${e(part)}</a>`).join("")}</div>` : ""}
      <section class="file-panel"><div class="latest-commit"><span class="commit-avatar">${icon("commit")}</span><strong>${e(repo.latest?.message || "Nenhum commit ainda")}</strong><a href="${repoHref(repo, "commits")}" class="commit-link">${short(repo.status?.head)} ${icon("clock")}</a></div>
      ${isFile ? `<div class="file-info">${icon("file")} ${e(file.split("/").pop())}<span>${files[file].split("\n").length} linhas · ${new TextEncoder().encode(files[file]).length} bytes</span>${button("copy-file", "Copiar", "copy", "small")}</div><div class="source-code"><pre class="line-numbers" aria-hidden="true">${files[file].split("\n").map((_, i) => i + 1).join("\n")}</pre><pre tabindex="0" aria-label="Conteúdo de ${e(file)}"><code>${e(files[file])}</code></pre></div>` : list.length ? `${file ? `<a class="file-row" href="${repoHref(repo, "code", file.split("/").slice(0, -1).join("/"))}">${icon("folder")}<span>..</span></a>` : ""}${list.map(([name, folder]) => `<a class="file-row" href="${repoHref(repo, "code", prefix + name)}">${icon(folder ? "folder" : "file", folder ? "folder-icon" : "")}<span>${e(name)}</span><span class="file-type">${folder ? "Diretório" : "Arquivo"}</span></a>`).join("")}` : empty(file ? "Pasta não encontrada" : "Pronto para o primeiro commit", file ? "Volte à raiz para navegar pelos arquivos deste snapshot." : "Adicione arquivos à pasta do projeto e faça um commit para vê-los aqui.", "code")}</section>
      ${!isFile && readme ? `<section class="readme-panel"><div class="panel-heading">${icon("file")} README.md ${badge("Prévia")}</div><article class="markdown">${markdown(files[readme])}</article></section>` : !file && !readme && repo.latest ? `<div class="readme-hint">${icon("file")} Adicione um README.md ao próximo commit para apresentar seu projeto.</div>` : ""}</div>
      <aside class="repo-about"><h2>Sobre o repositório</h2><p>Repositório ${repo.status?.upstream ? "derivado de um fork" : "local"} na rede GitTorrent. Cada commit preserva seu conteúdo e sua assinatura.</p><div class="about-line">${icon("shield")} ${repo.status?.origin_verified ? "Origem declarada e assinada" : "Identidade do repositório"}</div><div class="about-line">${icon("file")} ${count(repo)} arquivos no snapshot</div><div class="about-line">${icon("clock")} ${date(repo.latest?.timestamp)}</div><hr><h3>Endereço P2P</h3><div class="address-box"><code>${e(repo.status?.address)}</code><button class="icon-button" data-action="copy-address" aria-label="Copiar endereço P2P">${icon("copy")}</button></div><hr><h3>Distribuição</h3><p>${runningFor(repo) ? "O processo do nó está em execução para este projeto. Consulte a atividade para acompanhar a conexão." : "Semeie este projeto para disponibilizar seus commits assinados na rede."}</p>${button(runningFor(repo) ? "stop" : "seed", runningFor(repo) ? "Parar nó" : "Iniciar nó DHT", runningFor(repo) ? "stop" : "network", "full-width")}<p class="small-note">512 KB por commit de código.</p></aside></div>`;
}

function runningFor(repo: Repository) { return state.node.running && state.node.repoId === repo.id; }

function markdown(source: string) {
  let fenced = false;
  const lines: string[] = [];
  for (const raw of source.split("\n")) {
    if (raw.startsWith("```")) { lines.push(fenced ? "</code></pre>" : "<pre><code>"); fenced = !fenced; continue; }
    if (fenced) { lines.push(e(raw) + "\n"); continue; }
    let line = e(raw).replace(/`([^`]+)`/g, "<code>$1</code>").replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    const heading = /^(#{1,4}) (.*)$/.exec(line);
    if (heading) lines.push(`<h${heading[1].length}>${heading[2]}</h${heading[1].length}>`);
    else if (/^[-*] /.test(line)) lines.push(`<p class="md-list">• ${line.slice(2)}</p>`);
    else if (line.trim()) lines.push(`<p>${line}</p>`);
  }
  if (fenced) lines.push("</code></pre>");
  return lines.join("");
}

function historyPage(repo: Repository) {
  return `<div class="section-heading"><div><h2>Histórico de commits</h2><p>Snapshots e ancestrais, incluindo os pais de merges.</p></div>${button("commit", "Fazer commit", "plus", "primary")}</div><section class="history-panel">${history?.id !== repo.id ? '<div class="loading">Carregando histórico…</div>' : history.commits.length ? history.commits.map(c => `<article class="history-row">${icon("commit")}<div><h3>${e(c.message)}</h3><p><code>${short(c.author_pubkey)}</code> · ${date(c.timestamp)} · ${Object.keys(c.files).length} arquivos ${c.merge_parents.length ? "· Merge" : ""}</p></div><code class="hash">${short(c.hash)}</code></article>`).join("") + (history.truncated ? '<p class="small-note">Exibindo os primeiros 100 commits do grafo.</p>' : "") : empty("Um histórico para construir", "Seu primeiro commit aparecerá aqui.", "commit")}</section>`;
}

function activityPage() {
  return `<div class="section-heading"><div><h2>Atividade do workspace</h2><p>Operações desta sessão do servidor e saída do nó DHT.</p></div>${badge(state.node.running ? "Nó em execução" : "Nó parado", state.node.running ? "green" : "")}</div><section class="activity-panel">${state.activity.length ? [...state.activity].reverse().map(a => `<div class="log-row ${a.error ? "log-error" : ""}"><time>${time(a.time)}</time><pre>${e(a.message)}</pre></div>`).join("") : empty("Tudo tranquilo por aqui", "As operações e os retornos do backend aparecerão neste espaço.", "terminal")}</section>`;
}

function aboutPage(repo: Repository) {
  return `<div class="section-heading"><div><h2>Informações do projeto</h2><p>Identidade, origem e armazenamento local.</p></div>${button("verify", "Verificar cadeia", "shield")}</div><section class="info-panel">${[["Pasta local", repo.path], ["Endereço P2P", repo.status?.address], ["HEAD", repo.status?.head || "Sem commits"], ["Origem do fork", repo.status?.upstream || "Projeto original"], ["Declaração de origem", repo.status?.origin_verified ? "Presente e assinada" : "Não disponível (formato legado)"]].map(([k, v]) => `<div class="info-row"><strong>${k}</strong><code>${e(v)}</code></div>`).join("")}</section><div class="forget-row"><p>Remova o projeto da lista deste workspace. Os arquivos permanecem na pasta local.</p>${button("forget", "Remover da lista")}</div>`;
}

function setDialogRecovery(next?: Uint8Array) {
  if (dialogRecovery !== next) dialogRecovery?.fill(0);
  dialogRecovery = next;
}

type SecretFields = Partial<Record<"password" | "confirm" | "mnemonic", Uint8Array<ArrayBuffer>>>;

function openDialog(title: string, content: string, submit?: (data: FormData, secrets: SecretFields) => Promise<void>,
  submitLabel = "Continuar", recovery?: Uint8Array) {
  setDialogRecovery(recovery);
  dialog.innerHTML = `<form><div class="dialog-heading"><h2 id="dialog-title">${title}</h2><button type="button" data-action="close" class="icon-button" aria-label="Fechar">${icon("close")}</button></div><div class="dialog-content">${content}<p class="form-error" role="alert" hidden></p></div><div class="dialog-footer">${button("close", "Cancelar")}${submit ? `<button class="button primary" type="submit">${submitLabel}</button>` : ""}</div></form>`;
  dialog.querySelector("form")!.onsubmit = event => {
    event.preventDefault();
    if (!submit || busy) return;
    const form = event.currentTarget as HTMLFormElement;
    const secrets: SecretFields = {};
    for (const name of ["password", "confirm", "mnemonic"] as const) {
      const field = form.elements.namedItem(name) as HTMLInputElement | HTMLTextAreaElement | null;
      if (!field) continue;
      secrets[name] = secretEncoder.encode(field.value);
      field.value = "";
    }
    void work(async () => {
      try { await submit(new FormData(form), secrets); }
      finally { for (const bytes of Object.values(secrets)) bytes.fill(0); }
    });
  };
  if (!dialog.open) dialog.showModal();
}
const field = (name: string, label: string, placeholder = "", value = "", type = "text", required = true) => `<label class="field">${label}<input name="${name}" type="${type}" placeholder="${e(placeholder)}" value="${e(value)}" ${required ? "required" : ""} ${type === "password" ? 'autocomplete="new-password" maxlength="1024"' : ""}></label>`;
const value = (data: FormData, name: string) => String(data.get(name) ?? "");
const ensureIdentity = () => { if (state.profile?.unlocked) return true; identityDialog(); return false; };
const clearDialog = () => { setDialogRecovery(); dialog.replaceChildren(); };
const closeDialog = () => { clearDialog(); dialog.close(); };
dialog.addEventListener("close", () => { if (!dialog.open) clearDialog(); });
window.addEventListener("pagehide", () => { pageGeneration++; closeDialog(); });
dialog.addEventListener("cancel", event => { if (busy) event.preventDefault(); });

function identityDialog() {
  const profile = state.profile;
  if (!profile) { openDialog("Identidade indisponível", `<p>${e(state.profileError ?? "Atualize a página para tentar novamente.")}</p>`); return; }
  if (!profile.exists) {
    openDialog("Seu código começa com sua identidade", `<div class="dialog-hero">${icon("shield")}<p>Uma chave principal cria as identidades que assinam seus projetos, commits e pull requests.</p></div><div class="setup-options">${button("generate", "Gerar identidade e 24 palavras", "key", "primary full-width")}${button("restore", "Já tenho palavras de recuperação", "refresh", "full-width")}</div><p class="small-note">A chave só será salva depois de você guardar as palavras e escolher a proteção local.</p>`);
  } else if (!profile.unlocked) {
    openDialog("Desbloquear identidade", `<p>Informe a senha da sua chave principal. Ela permanece apenas na memória da sessão do servidor.</p>${field("password", "Senha", "Senha da identidade", "", "password")}`, async (_, secrets) => {
      await privatePost("/api/profile/unlock", secrets.password!); closeDialog(); await refresh(); toast("Identidade desbloqueada.");
    }, "Desbloquear");
  } else {
    openDialog("Sua identidade local", `<div class="identity-summary">${icon("shield")}<div><strong>Identidade disponível</strong><p>${profile.encrypted ? "Chave protegida com AES-256-GCM." : "Chave protegida pelas permissões do sistema."}</p></div></div><p class="path-text">${e(profile.path)}</p><div class="setup-options">${button("recovery", "Mostrar palavras de recuperação", "key", "full-width")}${button("backup", "Salvar backup da chave", "folder", "full-width")}${profile.encrypted ? button("lock", "Bloquear identidade", "shield", "full-width") : ""}</div><p class="small-note">Preserve também a pasta .p2pgit de cada projeto para recuperar seus endereços.</p>`);
  }
}

async function showRecovery(path: string, setup: boolean, input?: Uint8Array<ArrayBuffer>) {
  const generation = pageGeneration;
  const words = new Uint8Array(await (await privatePost(path, input)).arrayBuffer());
  try {
    if (generation !== pageGeneration) return;
    openDialog(setup ? "Guarde suas palavras de recuperação" : "Palavras de recuperação", `<p>Estas 24 palavras recuperam sua chave principal. Anote-as na ordem e guarde em um local privado, offline.</p><div class="word-grid"></div>${setup ? '<label class="checkbox"><input name="saved" type="checkbox" required>Guardei minhas 24 palavras em um local seguro.</label>' : '<p class="small-note">Feche esta janela para retirar as palavras da tela.</p>'}`, setup ? async () => protectionDialog(words) : undefined, "Escolher proteção", setup ? words : undefined);
    const grid = dialog.querySelector(".word-grid")!;
    for (let start = 0, number = 1; start < words.length; number++) {
      const separator = words.indexOf(32, start);
      const end = separator < 0 ? words.length : separator;
      const item = document.createElement("span");
      const index = document.createElement("small");
      index.textContent = String(number);
      item.append(index, wordDecoder.decode(words.subarray(start, end)));
      grid.append(item);
      start = end + 1;
    }
  } finally { if (dialogRecovery !== words) words.fill(0); }
}

function protectionDialog(words: Uint8Array) {
  openDialog("Proteja sua identidade", `<p>Escolha uma senha para criptografar a chave nesta máquina.</p>${field("password", "Senha", "Escolha uma senha", "", "password")}${field("confirm", "Repita a senha", "Confirme a senha", "", "password")}<p class="small-note">A senha local é independente das 24 palavras de recuperação.</p>`, async (_, secrets) => {
    const { password, confirm } = secrets;
    if (!password?.length || password.length > 4096) throw new Error("Informe uma senha para proteger a chave.");
    if (password.length !== confirm?.length || !password.every((byte, i) => byte === confirm[i])) throw new Error("As senhas não coincidem.");
    confirm.fill(0);
    const payload = new Uint8Array(2 + password.length + words.length);
    new DataView(payload.buffer).setUint16(0, password.length);
    payload.set(password, 2);
    payload.set(words, 2 + password.length);
    password.fill(0);
    await privatePost("/api/profile/restore", payload);
    closeDialog(); await refresh(); toast("Identidade criada. Você já pode criar seu primeiro projeto.");
  }, "Salvar identidade", words);
}

function repositoryDialog(fork = false) {
  if (!ensureIdentity()) return;
  openDialog(fork ? "Criar fork" : "Novo repositório", `<p>${fork ? "Crie sua própria cópia com identidade e origem assinadas." : "Dê um lugar ao seu próximo projeto. Uma nova pasta será criada nesta máquina."}</p>${fork ? field("source", "Origem", "Pasta, bundle JSON ou endereço .p2pgit", selected()?.path) : ""}${field("name", "Nome do repositório", "meu-projeto")}${field("parent", "Criar dentro de", "Caminho da pasta pai", state.workspace)}`, async data => {
    const repo = await api<Repository>(`/api/repositories/${fork ? "fork" : "new"}`, Object.fromEntries(data));
    closeDialog(); await refresh(); location.hash = repoHref(repo); toast(fork ? "Fork criado." : "Repositório criado.");
  }, fork ? "Criar fork" : "Criar repositório");
}

async function loadHistory() {
  const repo = selected(); if (!repo || route().tab !== "commits" || repo.error) return;
  const requestId = ++historyRequest;
  try {
    const result = await api<{ commits: Commit[]; truncated: boolean }>(`/api/history?id=${encodeURIComponent(repo.id)}`);
    if (requestId !== historyRequest) return;
    history = { id: repo.id, ...result };
    if (selected()?.id === repo.id && route().tab === "commits") render();
  } catch (error) { toast((error as Error).message, true); }
}

async function action(name: string) {
  const repo = selected();
  if (["all", "local", "forks"].includes(name)) { filter = name; menuOpen = false; location.hash = ""; render(); }
  else if (name === "menu") { menuOpen = !menuOpen; render(); }
  else if (name === "close") { if (!busy) closeDialog(); }
  else if (name === "refresh") await work(async () => { await refresh(); await loadHistory(); toast("Dados atualizados."); });
  else if (name === "identity") identityDialog();
  else if (name === "new" || name === "fork") repositoryDialog(name === "fork");
  else if (name === "open") openDialog("Abrir repositório local", `<p>Informe o caminho de uma pasta GitTorrent existente no computador que executa o Bun.</p>${field("path", "Caminho da pasta", "/caminho/do/projeto")}`, async data => {
    const repo = await api<Repository>("/api/repositories/open", Object.fromEntries(data)); closeDialog(); await refresh(); location.hash = repoHref(repo);
  }, "Abrir repositório");
  else if (name === "generate") await work(() => showRecovery("/api/profile/generate", true));
  else if (name === "restore") openDialog("Restaurar identidade", '<p>Informe suas 24 palavras em inglês, na ordem original.</p><label class="field">Palavras de recuperação<textarea name="mnemonic" rows="5" required autocomplete="off" spellcheck="false" placeholder="Suas 24 palavras…"></textarea></label>', async (_, secrets) => {
    await showRecovery("/api/profile/check-words", true, secrets.mnemonic);
  }, "Verificar palavras");
  else if (name === "recovery") await work(() => showRecovery("/api/profile/mnemonic", false));
  else if (name === "backup") openDialog("Salvar backup da chave", `<p>Salve uma cópia fora das pastas dos repositórios. A proteção atual da chave será preservada. O destino deve ser um arquivo novo.</p>${field("path", "Arquivo de destino", "/pasta-segura/identidade.json")}`, async data => { await api("/api/profile/export", Object.fromEntries(data)); closeDialog(); toast("Backup da chave salvo."); }, "Salvar backup");
  else if (name === "lock") await work(async () => { await api("/api/profile/lock", {}); closeDialog(); await refresh(); toast("Identidade bloqueada."); });
  else if (name === "commit" && repo && ensureIdentity()) openDialog("Fazer commit", `<p>O backend cria e assina um snapshot dos arquivos na pasta <strong>${e(repo.name)}</strong>, respeitando .p2pgitignore e o limite de 512 KB.</p>${field("message", "Mensagem do commit", "Descreva suas alterações")}`, async data => { await api("/api/commit", { id: repo.id, message: value(data, "message") }); history = null; closeDialog(); await refresh(); await loadHistory(); toast("Commit assinado e salvo."); }, "Assinar commit");
  else if (name === "pr" && repo && ensureIdentity()) {
    if (!repo.status?.head) { toast("Faça um commit antes de criar um pull request.", true); return; }
    openDialog("Criar pull request", `<p>Gere uma proposta assinada para o repositório de destino. O retorno informa o resultado da publicação na rede.</p>${field("target", "Endereço de destino", "Endereço .p2pgit", repo.status.upstream ?? "")}${field("path", "Arquivo JSON de saída", "/caminho/proposta.json", `${state.workspace}/pr_${short(repo.status.head)}.json`)}`, async data => {
      const result = await api<{ output: string; path: string }>("/api/pr", { id: repo.id, ...Object.fromEntries(data) }); await refresh(); openDialog("Resultado do pull request", `<p>Arquivo: <code>${e(result.path)}</code></p><pre class="result-output">${e(result.output || "Pull request criado.")}</pre>`);
    }, "Criar PR assinado");
  } else if (name === "seed" && repo && ensureIdentity()) await work(async () => { await api("/api/node/start", { id: repo.id }); await refresh(); toast("Processo do nó iniciado. Acompanhe a conexão em Atividade."); });
  else if (name === "stop") await work(async () => { await api("/api/node/stop", {}); await refresh(); toast("Nó encerrado."); });
  else if (name === "verify" && repo) await work(async () => { const result = await api<{ output: string }>("/api/verify", { id: repo.id }); openDialog("Verificação da cadeia", `<pre class="result-output">${e(result.output)}</pre>`); await refresh(); });
  else if (name === "forget" && repo) openDialog("Remover da lista", `<p>Remover <strong>${e(repo.name)}</strong> deste workspace? Os arquivos do repositório serão mantidos.</p>`, async () => { await api("/api/repositories/forget", { id: repo.id }); closeDialog(); location.hash = ""; await refresh(); }, "Remover da lista");
  else if (name === "copy-address" && repo) { await navigator.clipboard.writeText(repo.status?.address ?? ""); toast("Endereço copiado."); }
  else if (name === "copy-file" && repo) { await navigator.clipboard.writeText(repo.latest?.files[route().file] ?? ""); toast("Conteúdo copiado."); }
  else if (name === "network") openDialog("Rede descentralizada", `<div class="dialog-hero">${icon("network")}<p>O nó Kademlia distribui os commits assinados e recebe propostas de colaboração.</p></div><div class="network-status">${badge(state.node.running ? "Processo em execução" : "Nó parado", state.node.running ? "green" : "")}${badge(state.network ? "Backend com rede" : "Backend sem rede")}</div><p>Abra um projeto e use <strong>Semear</strong> para iniciar o nó. Configure os peers em <code>~/.p2pgit/bootstrap.txt</code>, um multiaddr por linha.</p><p class="small-note">O backend ainda não expõe contagem de peers nem taxas de transferência. A aba Atividade mostra a saída real do processo.</p>${state.node.running ? button("stop", "Parar nó", "stop") : ""}`);
  else if (name === "settings") openDialog("Configurações do workspace", `<p>A interface usa Bun e a CLI Rust local para executar as operações.</p><div class="settings-info"><strong>Backend</strong><code>${e(state.backend)}</code><strong>Pasta inicial</strong><code>${e(state.workspace)}</code><strong>Perfil da identidade</strong><code>${e(state.profile?.path || "Indisponível")}</code></div><p class="small-note">Use --backend, --workspace, --port e --state-file ao iniciar o servidor para alterar estas opções. A aplicação escuta apenas em 127.0.0.1.</p>`);
}

document.addEventListener("click", event => {
  const target = (event.target as HTMLElement).closest<HTMLElement>("[data-action]");
  if (target) void action(target.dataset.action!).catch(error => toast((error as Error).message, true));
});
document.addEventListener("input", event => { if ((event.target as HTMLElement).id === "global-search") { query = (event.target as HTMLInputElement).value; if (route().id) location.hash = ""; render(); } });
document.addEventListener("keydown", event => {
  if (event.key === "/" && !dialog.open && !(event.target as HTMLElement).closest("input, textarea, [contenteditable]")) { event.preventDefault(); document.querySelector<HTMLInputElement>("#global-search")?.focus(); }
});
window.addEventListener("hashchange", () => { menuOpen = false; render(); void loadHistory(); });
void refresh().then(loadHistory).catch(error => {
  app.innerHTML = `<div class="connection-error">${icon("network")}<h1>Não foi possível conectar</h1><p>${e((error as Error).message)}</p><p>Verifique se o servidor Bun está em execução e recarregue a página.</p></div>`;
});
setInterval(() => { if (!busy && !dialog.open && document.visibilityState === "visible") void refresh(false).catch(() => toast("Conexão com o servidor interrompida.", true)); }, 10000);
