"use strict";

const state = {
  csrf: "", username: "", config: null, selectedItem: null, items: [], nextCursor: null,
  itemsRequestId: 0, itemsLoading: false, itemsAppending: false,
  detailItem: null,
  discoveryFilter: "All content",
};
const $ = (selector) => document.querySelector(selector);
const authView = $("#auth-view");
const appView = $("#app-view");

function setMessage(selector, message, error = false) {
  const node = $(selector);
  if (!node) return;
  node.textContent = message || "";
  node.classList.toggle("error", error);
}

class UserFacingError extends Error {
  constructor(message, code = "") {
    super(message);
    this.name = "UserFacingError";
    this.code = code;
  }
}

const KNOWN_API_ERROR_CODES = new Set([
  "invalid_request", "request_too_large", "unauthenticated", "session_check_failed", "permission_denied",
  "forbidden", "not_found", "profile_not_found", "conflict", "registration_conflict", "invalid_credentials",
  "registration_closed", "invalid_invitation", "invalid_filename", "invalid_file", "file_too_large",
  "unsupported_file_type", "mime_mismatch", "image_dimensions_exceeded", "invalid_office_file",
  "archive_limits_exceeded", "active_office_content", "external_relationship", "active_pdf_content",
  "invalid_mp4", "video_limits_exceeded", "video_validation_unavailable", "payload_integrity_mismatch",
  "processing_failed", "native_backend_failed", "retry_limit_exceeded", "benchmark_failed",
  "storage_quota_exceeded", "active_job_exists", "rate_limited", "invalid_state", "service_unavailable",
  "internal_error",
]);

function statusErrorMessage(status) {
  if (status === 401) return "SecureBox couldn't confirm your sign-in. Sign in again, then retry.";
  if (status === 403) return "Your secure session or access level couldn't be confirmed. Refresh the page and try again.";
  if (status === 404) return "This item isn't available. It may have been deleted or belong to another account.";
  if (status === 409) return "This action can't be completed right now. Refresh the page and try again.";
  if (status === 413) return "This request is too large. Choose a smaller file or send less information, then try again.";
  if (status === 415) return "This file type isn't supported. Choose a JPG, JPEG, PNG, PDF, DOCX, XLSX, or MP4 file.";
  if (status === 422) return "Some information is missing or doesn't look right. Review the fields and try again.";
  if (status === 429) return "You've tried this too many times. Wait a little while, then try again.";
  if (status >= 500) return "SecureBox is having trouble completing this request. Try again in a moment.";
  return "SecureBox couldn't complete this request. Check the information and try again.";
}

async function responseError(response) {
  let payload = null;
  try { payload = await response.json(); } catch (_) { /* A proxy or network device may return a non-JSON error page. */ }
  const apiError = payload?.error;
  const code = typeof apiError?.code === "string" && KNOWN_API_ERROR_CODES.has(apiError.code) ? apiError.code : "";
  let message = code && typeof apiError?.message === "string" ? apiError.message : statusErrorMessage(response.status);
  if (code === "rate_limited") {
    const waitSeconds = Number(response.headers.get("Retry-After"));
    if (Number.isFinite(waitSeconds) && waitSeconds > 0) {
      const wait = waitSeconds < 60 ? `${Math.ceil(waitSeconds)} seconds` : `about ${Math.ceil(waitSeconds / 60)} minutes`;
      message += ` The wait is ${wait}.`;
    }
  }
  const requestId = typeof apiError?.request_id === "string" ? apiError.request_id : "";
  if (code === "internal_error" && /^[a-f0-9-]{1,64}$/i.test(requestId)) message += ` Reference: ${requestId}.`;
  return new UserFacingError(message, code);
}

function apiErrorMessage(error) {
  return error instanceof UserFacingError
    ? error.message
    : "Something went wrong. Try again. If the problem continues, contact the project maintainer.";
}

function redirectIfSignedOut(error) {
  if (error?.code !== "unauthenticated" || !state.username) return;
  showAuth();
  setMessage("#auth-message", error.message, true);
}

function setAppMessage(message, error = false) {
  let node = $("#app-message");
  if (!node) {
    const topbar = $(".topbar");
    if (!topbar) return;
    node = document.createElement("p");
    node.id = "app-message";
    node.className = "message";
    node.setAttribute("role", "alert");
    node.setAttribute("aria-live", "polite");
    topbar.insertAdjacentElement("afterend", node);
  }
  node.textContent = message || "";
  node.classList.toggle("error", error);
}

async function api(path, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set("Accept", "application/json");
  if (options.body && !(options.body instanceof FormData)) headers.set("Content-Type", "application/json");
  if (state.csrf && options.method && !["GET", "HEAD"].includes(options.method.toUpperCase())) headers.set("X-CSRF-Token", state.csrf);
  let response;
  try {
    response = await fetch(`/api/v1${path}`, { ...options, headers, credentials: "same-origin" });
  } catch (_) {
    throw new UserFacingError("Couldn't connect to SecureBox. Check your internet connection and try again.");
  }
  if (!response.ok) {
    const error = await responseError(response);
    redirectIfSignedOut(error);
    throw error;
  }
  if (response.status === 204) return null;
  try {
    return await response.json();
  } catch (_) {
    throw new UserFacingError("SecureBox sent an unexpected reply. Reload the page and try again.");
  }
}

function showApp(username) {
  state.username = username;
  $("#welcome").textContent = `Signed in as ${username}`;
  showWorkspacePage("files");
  setAppMessage("");
  authView.classList.add("hidden");
  appView.classList.remove("hidden");
  renderDemoSharing();
  loadItems();
}

function showAuth() {
  appView.classList.add("hidden");
  authView.classList.remove("hidden");
  state.csrf = "";
  state.username = "";
  state.itemsRequestId += 1;
  state.itemsLoading = false;
  state.itemsAppending = false;
  state.nextCursor = null;
  state.items = [];
  $("#file-list").replaceChildren();
}

function formatSize(size) {
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KiB`;
  return `${(size / (1024 * 1024)).toFixed(2)} MiB`;
}

function addCell(row, text) {
  const cell = document.createElement("td");
  cell.textContent = text;
  row.appendChild(cell);
  return cell;
}

function createAction(label, action, danger = false) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = `action-btn${danger ? " danger" : ""}`;
  button.textContent = label;
  button.addEventListener("click", action);
  return button;
}

const DEMO_STORE_KEY = "securebox-demo-sharing-v1";
function readDemoStore() {
  try {
    const value = JSON.parse(localStorage.getItem(DEMO_STORE_KEY) || "{}");
    return { publications: Array.isArray(value.publications) ? value.publications : [], requests: Array.isArray(value.requests) ? value.requests : [] };
  } catch (_) { return { publications: [], requests: [] }; }
}
function writeDemoStore(value) {
  try { localStorage.setItem(DEMO_STORE_KEY, JSON.stringify(value)); return true; }
  catch (_) { setAppMessage("Browser storage is unavailable, so this demo change could not be saved.", true); return false; }
}
function newDemoId() { return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`; }
function element(tag, className, content) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (content !== undefined) node.textContent = content;
  return node;
}
function renderDemoSharing() {
  const demo = readDemoStore();
  const search = $(".catalog-search input").value.trim().toLowerCase();
  const discoverList = $("#discover-list");
  discoverList.replaceChildren();
  const visible = demo.publications.filter((pub) => {
    const matchesSearch = [pub.title, pub.description, pub.owner, ...(pub.keywords || [])].join(" ").toLowerCase().includes(search);
    const category = pub.category === "Research paper" ? "Documents" : `${pub.category}s`;
    const matchesFilter = state.discoveryFilter === "All content" || state.discoveryFilter === category;
    return pub.published && matchesSearch && matchesFilter;
  });
  visible.forEach((pub) => {
    const row = element("article", "publication-row");
    const meta = element("p", "publication-meta", `${pub.category} · ${pub.owner} · ${new Date(pub.updatedAt).toLocaleDateString()}`);
    const title = element("h3", "", pub.title);
    const description = element("p", "publication-description", pub.description);
    const tags = element("p", "publication-tags", (pub.keywords || []).map((word) => `#${word}`).join("  "));
    const actions = element("div", "publication-actions");
    actions.append(element("span", "restricted-badge", `Restricted access · ${pub.fileName.split(".").pop().toUpperCase()}`));
    if (pub.owner === state.username) actions.append(element("span", "owner-badge", "Your publication"));
    else actions.append(createAction("Request access", () => requestPublicationAccess(pub)));
    row.append(meta, title, description, tags, actions);
    discoverList.appendChild(row);
  });
  $("#discover-empty").classList.toggle("hidden", visible.length > 0);

  const own = demo.publications.filter((pub) => pub.owner === state.username);
  renderPublicationRows("#my-publications-list", own, (pub, actions) => {
    actions.append(createAction("View in Discover", () => { showWorkspacePage("explore"); closeWorkspaceNav(); }));
    actions.append(createAction(pub.published ? "Unpublish" : "Publish", () => toggleDemoPublication(pub)));
  });
  $("#my-publications-empty").classList.toggle("hidden", own.length > 0);

  const myRequests = demo.requests.filter((request) => request.owner === state.username || request.requester === state.username);
  const requestList = $("#requests-list");
  requestList.replaceChildren();
  myRequests.forEach((request) => {
    const row = element("article", "publication-row request-row");
    const incoming = request.owner === state.username;
    row.append(element("p", "publication-meta", `${incoming ? "Incoming" : "Outgoing"} · ${request.status.toUpperCase()} · ${incoming ? request.requester : request.owner}`));
    row.append(element("h3", "", request.title), element("p", "publication-description", `Purpose: ${request.purpose}`));
    const actions = element("div", "publication-actions");
    if (incoming && request.status === "pending") {
      actions.append(createAction("Reject", () => updateDemoRequest(request.id, "rejected"), true));
      actions.append(createAction("Approve & generate package", () => approveDemoRequest(request.id)));
    }
    if (incoming && request.packageText) {
      actions.append(createAction("Download key package", () => downloadDemoPackage(request)));
      const disclosure = element("details", "package-disclosure");
      disclosure.appendChild(element("summary", "", "View package contents"));
      disclosure.appendChild(element("pre", "", request.packageText));
      row.appendChild(disclosure);
    }
    if (!incoming && request.status === "awaiting_key") actions.append(element("span", "restricted-badge", "Approved · still locked until package import"));
    row.appendChild(actions);
    requestList.appendChild(row);
  });
  $("#requests-empty").classList.toggle("hidden", myRequests.length > 0);

  const shared = demo.requests.filter((request) => request.requester === state.username && request.status === "active");
  renderPublicationRows("#shared-list", shared, (_request, actions) => actions.append(element("span", "owner-badge", "Demo access imported")));
  $("#shared-empty").classList.toggle("hidden", shared.length > 0);
}
function renderPublicationRows(selector, publications, addActions) {
  const list = $(selector);
  list.replaceChildren();
  publications.forEach((pub) => {
    const row = element("article", "publication-row");
    row.append(element("p", "publication-meta", `${pub.category} · ${pub.fileName || pub.title}`));
    row.append(element("h3", "", pub.title));
    row.append(element("p", "publication-description", pub.description || `Access requested by ${pub.requester}`));
    const actions = element("div", "publication-actions");
    addActions(pub, actions);
    row.appendChild(actions);
    list.appendChild(row);
  });
}
function requestPublicationAccess(pub) {
  const demo = readDemoStore();
  if (demo.requests.some((request) => request.publicationId === pub.id && request.requester === state.username && ["pending", "awaiting_key", "active"].includes(request.status))) {
    setAppMessage("You already have an open request for this publication."); return;
  }
  const purpose = window.prompt("Tell the publisher why you need access to this file:");
  if (!purpose?.trim()) return;
  demo.requests.unshift({ id: newDemoId(), publicationId: pub.id, title: pub.title, category: pub.category, fileName: pub.fileName, owner: pub.owner, requester: state.username, purpose: purpose.trim(), status: "pending", createdAt: new Date().toISOString() });
  if (writeDemoStore(demo)) { renderDemoSharing(); setAppMessage("Demo access request sent to the publisher."); }
}
function updateDemoRequest(id, status) {
  const demo = readDemoStore();
  const request = demo.requests.find((entry) => entry.id === id);
  if (request) request.status = status;
  if (writeDemoStore(demo)) renderDemoSharing();
}
function approveDemoRequest(id) {
  const demo = readDemoStore();
  const request = demo.requests.find((entry) => entry.id === id && entry.owner === state.username);
  if (!request) return;
  request.status = "awaiting_key";
  // Deliberately fake package: this UI demo has no cryptographic key service.
  request.packageText = JSON.stringify({ version: 1, demo_only: true, grant_id: `demo-${request.id}`, publication_id: request.publicationId, recipient: request.requester, algorithm: "RSA-OAEP-SHA256 (simulated)", encrypted_key: "DEMO-PACKAGE-NOT-A-REAL-KEY" }, null, 2);
  if (writeDemoStore(demo)) renderDemoSharing();
}
function downloadDemoPackage(request) {
  const blob = new Blob([request.packageText], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url; link.download = "securebox-demo-access.sbkey"; link.click();
  URL.revokeObjectURL(url);
}
function toggleDemoPublication(publication) {
  const demo = readDemoStore();
  const current = demo.publications.find((entry) => entry.id === publication.id);
  if (current) current.published = !current.published;
  if (writeDemoStore(demo)) renderDemoSharing();
}

function renderItem(item) {
  const row = document.createElement("tr");
  addCell(row, item.name);
  addCell(row, item.kind === "profile" ? "Profile" : item.name.split(".").pop().toUpperCase());
  addCell(row, formatSize(item.size_bytes));
  const statusCell = addCell(row, "");
  const badge = document.createElement("span");
  badge.className = `status-pill ${item.status}`;
  badge.textContent = ({ queued: "Waiting", processing: "Processing", complete: "Ready", failed: "Needs attention" })[item.status] || "Available";
  statusCell.appendChild(badge);
  if (item.status === "failed") {
    const detail = document.createElement("span");
    detail.className = "helper";
    detail.textContent = item.error_message || "This item could not be processed. Delete it and upload it again.";
    statusCell.appendChild(detail);
  }
  const actions = document.createElement("td");
  actions.className = "item-actions";
  actions.appendChild(createAction("Details", () => openItemDetails(item)));
  if (item.status === "complete") actions.appendChild(createAction("Compare", () => openComparison(item)));
  actions.appendChild(createAction("Delete", () => deleteItem(item), true));
  row.appendChild(actions);
  return row;
}

function openItemDetails(item) {
  state.detailItem = item;
  const demo = readDemoStore();
  const publication = demo.publications.find((entry) => entry.itemId === item.id && entry.owner === state.username);
  $("#item-detail-title").textContent = item.name;
  $("#item-detail-meta").textContent = `${item.kind === "profile" ? "Private profile" : item.name.split(".").pop().toUpperCase()} · ${formatSize(item.size_bytes)} · ${item.status}`;
  $("#publish-enabled").checked = Boolean(publication?.published);
  $("#publish-enabled").disabled = item.status !== "complete";
  $("#publication-fields").classList.toggle("hidden", !publication?.published);
  $("#publication-title").required = Boolean(publication?.published);
  $("#publication-description").required = Boolean(publication?.published);
  $("#publication-title").value = publication?.title || item.name.replace(/\.[^.]+$/, "");
  $("#publication-description").value = publication?.description || "";
  $("#publication-category").value = publication?.category || (item.name.toLowerCase().endsWith(".pdf") ? "Research paper" : "Document");
  $("#publication-keywords").value = (publication?.keywords || []).join(", ");
  $("#owner-key-fingerprint").textContent = `Owner: ${state.username} · Item ID: ${item.id}`;
  $("#item-detail-panel").classList.remove("hidden");
  setMessage("#publication-message", "");
}

function closeItemDetails() {
  $("#item-detail-panel").classList.add("hidden");
  state.detailItem = null;
}

function saveItemPublication(event) {
  event.preventDefault();
  const item = state.detailItem;
  if (!item) return;
  const demo = readDemoStore();
  const existingIndex = demo.publications.findIndex((entry) => entry.itemId === item.id && entry.owner === state.username);
  if (item.status !== "complete" && $("#publish-enabled").checked) {
    setMessage("#publication-message", "Wait until file processing is complete before publishing.", true); return;
  }
  if (!$("#publish-enabled").checked) {
    if (existingIndex !== -1) demo.publications.splice(existingIndex, 1);
    if (writeDemoStore(demo)) {
      setMessage("#publication-message", "Publication removed from Discover.");
      renderDemoSharing();
    }
    return;
  }
  const title = $("#publication-title").value.trim();
  const description = $("#publication-description").value.trim();
  if (!title || !description) { setMessage("#publication-message", "Add a title and description to publish this item.", true); return; }
  const publication = {
    id: existingIndex === -1 ? newDemoId() : demo.publications[existingIndex].id,
    itemId: item.id, owner: state.username, fileName: item.name, fileSize: item.size_bytes,
    title, description, category: $("#publication-category").value,
    keywords: $("#publication-keywords").value.split(",").map((word) => word.trim()).filter(Boolean),
    published: true, updatedAt: new Date().toISOString(),
  };
  if (existingIndex === -1) demo.publications.unshift(publication);
  else demo.publications[existingIndex] = publication;
  if (writeDemoStore(demo)) {
    setMessage("#publication-message", "Published to Discover. Only this title and description are listed publicly.");
    renderDemoSharing();
  }
}

function updateLoadMore() {
  const button = $("#load-more");
  button.hidden = !state.nextCursor && !state.itemsAppending;
  button.disabled = state.itemsLoading;
  button.textContent = state.itemsLoading && state.itemsAppending ? "Loading…" : "Load more";
  $("#items-status").textContent = state.itemsLoading
    ? (state.itemsAppending ? "Loading more items…" : "Refreshing items…")
    : "";
}

async function loadItems({ append = false } = {}) {
  if (append && (state.itemsLoading || !state.nextCursor)) return;
  const requestId = ++state.itemsRequestId;
  const cursor = append ? state.nextCursor : null;
  state.itemsLoading = true;
  state.itemsAppending = append;
  if (!append) {
    state.nextCursor = null;
    state.items = [];
    $("#file-list").replaceChildren();
    $("#empty-state").textContent = "Nothing stored yet. Add a synthetic test file or profile above.";
  }
  updateLoadMore();
  try {
    const suffix = cursor ? `&cursor=${encodeURIComponent(cursor)}` : "";
    const result = await api(`/items?limit=50${suffix}`);
    if (requestId !== state.itemsRequestId) return;
    const incoming = Array.isArray(result.items) ? result.items : [];
    let visibleItems = incoming;
    if (append) {
      const knownIds = new Set(state.items.map((item) => item.id));
      visibleItems = incoming.filter((item) => !knownIds.has(item.id));
      state.items = [...state.items, ...visibleItems];
    } else {
      state.items = incoming;
    }
    state.nextCursor = typeof result.next_cursor === "string" && result.next_cursor ? result.next_cursor : null;
    for (const item of visibleItems) $("#file-list").appendChild(renderItem(item));
    $("#empty-state").classList.toggle("hidden", state.items.length > 0);
    renderDemoSharing();
    setAppMessage("");
  } catch (error) {
    if (requestId !== state.itemsRequestId) return;
    if (state.items.length === 0) {
      $("#empty-state").textContent = apiErrorMessage(error);
      $("#empty-state").classList.remove("hidden");
    } else {
      setAppMessage(`Could not load more items. ${apiErrorMessage(error)}`, true);
    }
  } finally {
    if (requestId === state.itemsRequestId) {
      state.itemsLoading = false;
      state.itemsAppending = false;
      updateLoadMore();
    }
  }
}

async function pollJob(jobId, itemId) {
  for (let attempt = 0; attempt < 120; attempt += 1) {
    const job = await api(`/jobs/${encodeURIComponent(jobId)}`);
    if (job.status === "complete") {
      await loadItems();
      return true;
    }
    if (job.status === "failed") throw new UserFacingError(job.error_message || "The file could not be processed. Check that it is supported, then upload it again.");
    if (itemId && attempt % 3 === 0) await loadItems();
    await new Promise((resolve) => window.setTimeout(resolve, 1500));
  }
  throw new UserFacingError("This is taking longer than expected. Refresh the item list in a moment before uploading the file again.");
}

function uploadWithProgress(file) {
  return new Promise((resolve, reject) => {
    const form = new FormData();
    form.append("file", file, file.name);
    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/v1/files");
    xhr.withCredentials = true;
    xhr.setRequestHeader("Accept", "application/json");
    if (state.csrf) xhr.setRequestHeader("X-CSRF-Token", state.csrf);
    xhr.upload.addEventListener("progress", (event) => {
      if (event.lengthComputable) {
        const percent = Math.round((event.loaded / event.total) * 100);
        const step = percent >= 100 ? "p100" : percent >= 75 ? "p75" : percent >= 50 ? "p50" : "p25";
        $("#progress-bar").className = `progress-bar ${step}`;
      }
    });
    xhr.addEventListener("load", async () => {
      let payload = {};
      try { payload = JSON.parse(xhr.responseText); } catch (_) { /* handled below */ }
      if (xhr.status >= 200 && xhr.status < 300) {
        if (typeof payload?.job_id !== "string" || typeof payload?.item_id !== "string") {
          reject(new UserFacingError("SecureBox received the upload but couldn't confirm that processing started. Refresh the item list before uploading again."));
        } else resolve(payload);
      } else {
        const error = await responseError({
          status: xhr.status,
          headers: { get: (name) => xhr.getResponseHeader(name) },
          json: async () => payload,
        });
        redirectIfSignedOut(error);
        reject(error);
      }
    });
    xhr.addEventListener("error", () => reject(new UserFacingError("The upload couldn't reach SecureBox. Check your internet connection and try again.")));
    xhr.addEventListener("abort", () => reject(new UserFacingError("The upload was cancelled before it finished.")));
    xhr.send(form);
  });
}

async function handleFile(file) {
  const ext = file.name.split(".").pop().toLowerCase();
  const limit = state.config?.max_file_bytes?.[ext];
  if (!limit) {
    setMessage("#upload-message", "Choose a JPG, JPEG, PNG, PDF, DOCX, XLSX, or MP4 file.", true);
    return;
  }
  if (file.size > limit) {
    setMessage("#upload-message", `This file is larger than the ${formatSize(limit)} limit. Choose a smaller file and try again.`, true);
    return;
  }
  $("#upload-progress").classList.remove("hidden");
  $("#progress-bar").className = "progress-bar";
  setMessage("#upload-message", "");
  $("#upload-status").textContent = "Uploading and validating…";
  try {
    const queued = await uploadWithProgress(file);
    $("#upload-status").textContent = "Encrypting three variants…";
    await pollJob(queued.job_id, queued.item_id);
    $("#progress-bar").className = "progress-bar p100";
    $("#upload-status").textContent = "Saved and encrypted.";
  } catch (error) {
    setMessage("#upload-message", apiErrorMessage(error), true);
    $("#upload-status").textContent = "Upload not completed.";
  }
}

async function saveProfile(event) {
  event.preventDefault();
  const fields = new FormData(event.currentTarget);
  const profile = {};
  for (const [name, value] of fields.entries()) if (String(value).trim()) profile[name] = String(value).trim();
  setMessage("#profile-message", "Encrypting profile…");
  try {
    const queued = await api("/me/profile", { method: "PUT", body: JSON.stringify(profile) });
    await pollJob(queued.job_id, queued.item_id);
    setMessage("#profile-message", "Profile snapshot saved.");
  } catch (error) {
    setMessage("#profile-message", apiErrorMessage(error), true);
  }
}

async function loadProfile() {
  try {
    const result = await api("/me/profile?algorithm=aes");
    const profile = result.profile;
    for (const name of ["display_name", "contact_email", "phone", "address", "date_of_birth", "national_id"]) {
      const input = $(`#profile-form [name="${name}"]`);
      input.value = profile[name] || "";
    }
    setMessage("#profile-message", "Decrypted profile loaded for this session.");
  } catch (error) {
    setMessage("#profile-message", apiErrorMessage(error), true);
  }
}

async function openComparison(item) {
  state.selectedItem = item;
  $("#compare-title").textContent = item.name;
  $("#compare-grid").replaceChildren();
  $("#benchmark-output").classList.add("hidden");
  $("#benchmark-message").textContent = "Loading comparison…";
  $("#compare-panel").classList.remove("hidden");
  $("#load-profile-compare").classList.toggle("hidden", item.kind !== "profile");
  try {
    const result = await api(`/items/${encodeURIComponent(item.id)}/variants`);
    for (const variant of result.variants) {
      const card = document.createElement("article");
      card.className = "variant-card";
      const title = document.createElement("h4");
      title.textContent = variant.algorithm.toUpperCase();
      const mode = document.createElement("p");
      mode.className = "variant-mode";
      mode.textContent = variant.mode;
      card.append(title, mode);
      card.appendChild(stat("Backend", variant.backend));
      card.appendChild(stat("Ciphertext", formatSize(variant.ciphertext_bytes)));
      card.appendChild(stat("Encrypt time", `${variant.encryption_ms.toFixed(4)} ms`));
      const preview = document.createElement("code");
      preview.className = "variant-preview";
      const previewData = await api(`/items/${encodeURIComponent(item.id)}/variants/${variant.algorithm}/ciphertext`);
      preview.textContent = previewData.preview_base64;
      const download = createAction(`Download via ${variant.algorithm.toUpperCase()}`, () => downloadVariant(item, variant.algorithm));
      card.append(preview, download);
      $("#compare-grid").appendChild(card);
    }
    $("#benchmark-message").textContent = "";
  } catch (error) {
    setMessage("#benchmark-message", apiErrorMessage(error), true);
  }
}

async function downloadVariant(item, algorithm) {
  try {
    let response;
    try {
      response = await fetch(`/api/v1/items/${encodeURIComponent(item.id)}/variants/${algorithm}/download`, {
        headers: { Accept: "application/octet-stream, application/json" },
        credentials: "same-origin",
      });
    } catch (_) {
      throw new UserFacingError("Couldn't connect to SecureBox. Check your internet connection and try the download again.");
    }
    if (!response.ok) {
      const error = await responseError(response);
      redirectIfSignedOut(error);
      throw error;
    }
    const file = await response.blob();
    const link = document.createElement("a");
    const objectUrl = URL.createObjectURL(file);
    link.href = objectUrl;
    link.rel = "noopener";
    const disposition = response.headers.get("Content-Disposition") || "";
    const encodedName = disposition.match(/filename\*=UTF-8''([^;]+)/i)?.[1];
    const plainName = disposition.match(/filename="?([^";]+)"?/i)?.[1];
    try { link.download = encodedName ? decodeURIComponent(encodedName) : plainName || item.name || "download"; }
    catch (_) { link.download = item.name || "download"; }
    link.click();
    window.setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    setAppMessage("");
  } catch (error) {
    setAppMessage(apiErrorMessage(error), true);
  }
}

function stat(label, value) {
  const p = document.createElement("p");
  p.className = "variant-stat";
  const strong = document.createElement("strong");
  strong.textContent = `${label}: `;
  p.append(strong, document.createTextNode(value));
  return p;
}

async function runBenchmark() {
  if (!state.selectedItem) return;
  setMessage("#benchmark-message", "Queueing benchmark…");
  $("#benchmark-output").classList.add("hidden");
  try {
    const queued = await api(`/items/${encodeURIComponent(state.selectedItem.id)}/benchmarks`, { method: "POST" });
    for (let attempt = 0; attempt < 240; attempt += 1) {
      const run = await api(`/benchmark-runs/${encodeURIComponent(queued.run_id)}`);
      if (run.status === "complete") {
        $("#benchmark-output").textContent = JSON.stringify(run.results, null, 2);
        $("#benchmark-output").classList.remove("hidden");
        setMessage("#benchmark-message", "Five samples completed for each algorithm.");
        return;
      }
      if (run.status === "failed") throw new UserFacingError(run.error_message || "The comparison couldn't finish. Try again later.");
      setMessage("#benchmark-message", "Running bounded comparison…");
      await new Promise((resolve) => window.setTimeout(resolve, 1500));
    }
    throw new UserFacingError("The comparison is taking longer than expected. Check again shortly before starting another one.");
  } catch (error) {
    setMessage("#benchmark-message", apiErrorMessage(error), true);
  }
}

async function deleteItem(item) {
  if (!window.confirm(`Delete “${item.name}”?`)) return;
  try {
    await api(`/items/${encodeURIComponent(item.id)}`, { method: "DELETE" });
    $("#compare-panel").classList.add("hidden");
    await loadItems();
  } catch (error) {
    setAppMessage(apiErrorMessage(error), true);
  }
}

function switchAuth(register) {
  $("#login-form").classList.toggle("hidden", register);
  $("#register-form").classList.toggle("hidden", !register);
  $("#show-login").classList.toggle("active", !register);
  $("#show-register").classList.toggle("active", register);
  $("#show-login").setAttribute("aria-selected", String(!register));
  $("#show-register").setAttribute("aria-selected", String(register));
  setMessage("#auth-message", "");
}

async function bootstrap() {
  try {
    state.config = await api("/config");
    const mode = state.config.registration_mode;
    $("#registration-note").textContent = mode === "closed" ? "Account registration is closed." : mode === "invite" ? "Account creation requires an invitation code." : "Use synthetic data. Registration is open for local development.";
    $("#show-register").classList.toggle("hidden", mode === "closed");
    $("#invitation-field").classList.toggle("hidden", mode !== "invite");
    const session = await api("/auth/session");
    if (session.authenticated) {
      state.csrf = session.csrf_token;
      showApp(session.username);
    }
  } catch (error) {
    setMessage("#auth-message", apiErrorMessage(error), true);
  }
}

$("#show-login").addEventListener("click", () => switchAuth(false));
$("#show-register").addEventListener("click", () => switchAuth(true));
document.querySelectorAll(".sidebar-link").forEach((link) => {
  link.addEventListener("click", (event) => {
    event.preventDefault();
    showWorkspacePage(link.dataset.page);
    closeWorkspaceNav();
  });
});
$("#publish-enabled").addEventListener("change", (event) => {
  const enabled = event.currentTarget.checked;
  $("#publication-fields").classList.toggle("hidden", !enabled);
  $("#publication-title").required = enabled;
  $("#publication-description").required = enabled;
});
$("#publication-form").addEventListener("submit", saveItemPublication);
$("#close-item-detail").addEventListener("click", closeItemDetails);
$("#close-item-detail-footer").addEventListener("click", closeItemDetails);
$("#item-detail-panel").addEventListener("click", (event) => { if (event.target === $("#item-detail-panel")) closeItemDetails(); });
$(".catalog-search input").addEventListener("input", renderDemoSharing);
document.querySelectorAll(".filter-chip").forEach((button) => button.addEventListener("click", () => {
  document.querySelectorAll(".filter-chip").forEach((candidate) => candidate.classList.remove("active"));
  button.classList.add("active");
  state.discoveryFilter = button.textContent.trim();
  renderDemoSharing();
}));
$("#import-package-form").addEventListener("submit", (event) => {
  event.preventDefault();
  try {
    const packageData = JSON.parse($("#access-package-input").value);
    const requestId = typeof packageData.grant_id === "string" ? packageData.grant_id.replace(/^demo-/, "") : "";
    const demo = readDemoStore();
    const request = demo.requests.find((entry) => entry.id === requestId && entry.requester === state.username && entry.status === "awaiting_key");
    if (!packageData.demo_only || packageData.recipient !== state.username || !request) throw new Error("This demo package doesn't match an approved request for this account.");
    request.status = "active";
    if (writeDemoStore(demo)) {
      $("#access-package-input").value = "";
      setMessage("#import-package-message", "Demo package imported. The request is marked active; actual file decryption needs the backend key service.");
      renderDemoSharing();
    }
  } catch (error) { setMessage("#import-package-message", error instanceof SyntaxError ? "Paste the contents of the .sbkey package." : error.message, true); }
});
function showWorkspacePage(page) {
  const panels = document.querySelectorAll(".page-panel");
  const links = document.querySelectorAll(".sidebar-link[data-page]");
  panels.forEach((panel) => panel.classList.toggle("hidden", panel.dataset.page !== page));
  links.forEach((link) => {
    const active = link.dataset.page === page;
    link.classList.toggle("active", active);
    if (active) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  window.scrollTo({ top: 0, behavior: "smooth" });
}
const navTrigger = $("#nav-trigger");
const workspaceNav = $("#workspace-nav");
const navBackdrop = $("#nav-backdrop");
function setWorkspaceNav(open) {
  navTrigger.setAttribute("aria-expanded", String(open));
  navTrigger.setAttribute("aria-label", open ? "Close navigation" : "Open navigation");
  workspaceNav.classList.toggle("nav--active", open);
  navBackdrop.classList.toggle("hidden", !open);
  document.body.classList.toggle("nav-open", open);
}
function closeWorkspaceNav() { setWorkspaceNav(false); }
navTrigger.addEventListener("click", () => setWorkspaceNav(navTrigger.getAttribute("aria-expanded") !== "true"));
navBackdrop.addEventListener("click", closeWorkspaceNav);
document.addEventListener("keydown", (event) => { if (event.key === "Escape") closeWorkspaceNav(); });
$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const formElement = event.currentTarget;
  const form = new FormData(formElement);
  try {
    const result = await api("/auth/login", { method: "POST", body: JSON.stringify({ username: form.get("username"), password: form.get("password") }) });
    state.csrf = result.csrf_token;
    formElement.reset();
    showApp(result.username);
  } catch (error) {
    setMessage("#auth-message", apiErrorMessage(error), true);
  }
});
$("#register-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const formElement = event.currentTarget;
  const form = new FormData(formElement);
  const payload = { username: form.get("username"), password: form.get("password") };
  if (form.get("invitation_code")) payload.invitation_code = form.get("invitation_code");
  try {
    await api("/auth/register", { method: "POST", body: JSON.stringify(payload) });
    formElement.reset();
    switchAuth(false);
    setMessage("#auth-message", "Account created. Sign in to continue.");
  } catch (error) {
    setMessage("#auth-message", apiErrorMessage(error), true);
  }
});
$("#logout").addEventListener("click", async () => {
  try {
    await api("/auth/logout", { method: "POST" });
  } catch (error) {
    setAppMessage(`Secure sign-out couldn't be confirmed. ${apiErrorMessage(error)}`, true);
    return;
  }
  showAuth();
  setMessage("#auth-message", "You are signed out.");
});
$("#file-upload").addEventListener("change", (event) => {
  const file = event.currentTarget.files?.[0];
  if (file) handleFile(file);
  event.currentTarget.value = "";
});
$("#profile-form").addEventListener("submit", saveProfile);
$("#load-profile").addEventListener("click", loadProfile);
$("#refresh-items").addEventListener("click", loadItems);
$("#load-more").addEventListener("click", () => loadItems({ append: true }));
const closeComparison = () => $("#compare-panel").classList.add("hidden");
$("#close-compare").addEventListener("click", closeComparison);
$("#close-compare-footer").addEventListener("click", closeComparison);
$("#compare-panel").addEventListener("click", (event) => {
  if (event.target === $("#compare-panel")) closeComparison();
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !$("#compare-panel").classList.contains("hidden")) closeComparison();
  if (event.key === "Escape" && !$("#item-detail-panel").classList.contains("hidden")) closeItemDetails();
});
$("#run-benchmark").addEventListener("click", runBenchmark);
$("#load-profile-compare").addEventListener("click", async () => {
  closeComparison();
  await loadProfile();
  $("#profile-section").scrollIntoView({ behavior: "smooth", block: "start" });
});
$("#delete-account").addEventListener("click", async () => {
  const approved = window.confirm("Permanently delete your account and all SecureBox items? Provider backups may remain until their stated expiry.");
  if (!approved) return;
  const button = $("#delete-account");
  button.disabled = true;
  try {
    await api("/me", { method: "DELETE" });
    showAuth();
    setMessage("#auth-message", "Your account is closed. Encrypted objects are being removed, with retries if storage is temporarily unavailable.");
  } catch (error) {
    setAppMessage(apiErrorMessage(error), true);
  } finally {
    button.disabled = false;
  }
});

bootstrap();
