"use strict";

const state = {
  csrf: "", username: "", config: null, selectedItem: null, items: [], nextCursor: null,
  itemsRequestId: 0, itemsLoading: false, itemsAppending: false,
  detail: null, sharedDetail: null, workspacePage: "files", sharingPage: null,
  discoveryFilter: "", sessionGeneration: 0, approvalKeys: new Map(),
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
  "publication_exists", "item_not_ready", "recipient_key_required", "request_already_open",
  "grant_locked", "grant_inactive", "invalid_package", "idempotency_conflict", "operation_in_progress",
  "vault_unavailable", "reauthentication_failed", "signing_key_required", "unsupported_pdf",
  "pdf_signing_failed", "content_authentication_failed", "key_generation_failed", "key_wrap_failed",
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
  setMessage("#app-message", message, error);
}

async function api(path, { raw = false, ...options } = {}) {
  const generation = state.sessionGeneration;
  const headers = new Headers(options.headers || {});
  headers.set("Accept", raw ? "*/*" : "application/json");
  if (options.body && !(options.body instanceof FormData)) headers.set("Content-Type", "application/json");
  if (state.csrf && options.method && !["GET", "HEAD"].includes(options.method.toUpperCase())) headers.set("X-CSRF-Token", state.csrf);
  let response;
  try {
    response = await fetch(`/api/v1${path}`, { ...options, headers, credentials: "same-origin" });
  } catch (_) {
    throw new UserFacingError("Couldn't connect to SecureBox. Check your internet connection and try again.");
  }
  if (generation !== state.sessionGeneration) throw new UserFacingError("Your session changed. Try again.");
  if (!response.ok) {
    const error = await responseError(response);
    if (generation === state.sessionGeneration) redirectIfSignedOut(error);
    throw error;
  }
  if (response.status === 204) return null;
  if (raw) return response;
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
  loadItems();
}

function showAuth() {
  state.sessionGeneration += 1;
  closeItemDetails();
  closeSharedDetails();
  closeComparison();
  closeWorkspaceNav();
  if ($("#password-dialog").open) $("#password-dialog").close("cancel");
  appView.classList.add("hidden");
  authView.classList.remove("hidden");
  state.csrf = "";
  state.username = "";
  state.sharingPage = null;
  state.approvalKeys.clear();
  for (const sources of Object.values(sharingLists)) {
    for (const source of sources) $(source.list).replaceChildren();
  }
  $("#publication-form").reset();
  $("#owner-key-status").replaceChildren();
  $("#compare-grid").replaceChildren();
  $("#access-package-input").value = "";
  $("#discover-key-setup").classList.add("hidden");
  $("#discover-key-setup").disabled = false;
  $(".catalog-search input").value = "";
  state.discoveryFilter = "";
  document.querySelectorAll(".filter-chip").forEach((button) => {
    button.classList.toggle("active", !button.dataset.category);
    button.setAttribute("aria-pressed", String(!button.dataset.category));
  });
  $("#profile-form").reset();
  setMessage("#profile-message", "");
  setMessage("#import-package-message", "");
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

function confirmActionPassword(title) {
  const dialog = $("#password-dialog");
  if (dialog.open) return Promise.resolve(null);
  const input = $("#action-password");
  $("#password-dialog-title").textContent = title;
  dialog.returnValue = "cancel";
  return new Promise((resolve) => {
    dialog.addEventListener("close", () => {
      const password = dialog.returnValue === "confirm" ? input.value : null;
      input.value = "";
      resolve(password);
    }, { once: true });
    dialog.showModal();
  });
}
$("#cancel-password").addEventListener("click", () => $("#password-dialog").close("cancel"));


function element(tag, className, content) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (content !== undefined) node.textContent = content;
  return node;
}

const categories = {
  research_paper: "Research paper", document: "Document", dataset: "Dataset", image: "Image", video: "Video",
};
const sharingLists = {
  explore: [{ path: "/publications", list: "#discover-list", empty: "#discover-empty" }],
  publications: [{ path: "/me/publications", list: "#my-publications-list", empty: "#my-publications-empty" }],
  requests: [
    { path: "/requests/incoming", list: "#incoming-list", empty: "#incoming-empty", incoming: true },
    { path: "/requests/outgoing", list: "#outgoing-list", empty: "#outgoing-empty", incoming: false },
  ],
  shared: [{ path: "/me/shared", list: "#shared-list", empty: "#shared-empty" }],
};

function sharingAction(label, action, danger = false) {
  return createAction(label, async (event) => {
    const button = event.currentTarget;
    const generation = state.sessionGeneration;
    button.disabled = true;
    setAppMessage("");
    try {
      await action();
    } catch (error) {
      if (generation === state.sessionGeneration) setAppMessage(apiErrorMessage(error), true);
    } finally {
      button.disabled = false;
    }
  }, danger);
}

function sharingRow(list, title, meta, description = "") {
  const row = element("article", "publication-row");
  row.append(element("p", "publication-meta", meta), element("h3", "", title));
  if (description) row.append(element("p", "publication-description", description));
  const actions = element("div", "publication-actions");
  row.append(actions);
  list.append(row);
  return actions;
}

function renderSharingRow(page, source, entry) {
  const list = $(source.list);
  if (page === "requests") {
    const actions = sharingRow(list, entry.title,
      [entry.status.replaceAll("_", " "), entry.counterpart_username].join(" · "), "Purpose: " + entry.purpose);
    if (source.incoming && entry.status === "pending") {
      actions.append(
        sharingAction("Reject", () => changeRequest(entry, "reject"), true),
        sharingAction("Approve & generate package", () => changeRequest(entry, "approve")),
      );
    }
    if (source.incoming && ["active", "awaiting_key"].includes(entry.status) && entry.grant_id) {
      actions.append(
        sharingAction("Copy key package", () => exportPackage(entry.grant_id, true)),
        sharingAction("Download key package", () => exportPackage(entry.grant_id, false)),
        sharingAction("Revoke access", async () => {
          await api("/grants/" + entry.grant_id + "/revoke", { method: "POST" });
          await loadSharingPage("requests");
        }, true),
      );
    }
    return;
  }
  if (page === "shared") {
    const actions = sharingRow(list, entry.title, entry.content_type + " · Expires " + new Date(entry.expires_at).toLocaleString());
    actions.append(createAction("View file details", () => openSharedDetails(entry)));
    return;
  }

  const own = page === "publications";
  const metadata = [categories[entry.category], entry.publisher_username];
  metadata.push(own ? entry.status : entry.content_kind.toUpperCase());
  if (!own) metadata.push(new Date(entry.published_at).toLocaleDateString());
  const actions = sharingRow(list, entry.title, metadata.join(" · "), entry.description);
  if (entry.keywords.length) actions.before(element("p", "publication-tags", entry.keywords.map((word) => "#" + word).join("  ")));
  if (entry.signed) actions.append(element("span", "owner-badge", "Signed PDF"));
  if (own) {
    actions.append(
      sharingAction("Edit details", async () => openItemDetails(await api("/items/" + entry.item_id), entry)),
      sharingAction(entry.status === "published" ? "Unpublish" : "Publish", async () => {
        await api("/publications/" + entry.id, entry.status === "published"
          ? { method: "DELETE" }
          : { method: "PATCH", body: JSON.stringify({ status: "published" }) });
        await loadSharingPage("publications");
      }),
    );
  } else if (entry.publisher_username === state.username) {
    actions.append(element("span", "owner-badge", "Your publication"));
  } else {
    actions.append(sharingAction("Request access", () => requestPublicationAccess(entry)));
  }
}

async function loadSharingPage(page, append = false) {
  if (!state.username || state.workspacePage !== page || !sharingLists[page]) return;
  let current = state.sharingPage;
  if (append && (!current || current.loading)) return;
  if (!append) {
    current = { sources: sharingLists[page].map((source) => ({ ...source, cursor: null })) };
    state.sharingPage = current;
    for (const source of current.sources) {
      $(source.list).replaceChildren();
      $(source.empty).classList.add("hidden");
    }
  }
  current.loading = true;
  $("#sharing-more").disabled = true;
  setMessage("#sharing-status", "Loading…");
  try {
    const sources = append ? current.sources.filter((source) => source.cursor) : current.sources;
    const results = await Promise.all(sources.map((source) => {
      const params = new URLSearchParams();
      if (source.cursor) params.set("cursor", source.cursor);
      if (page === "explore") {
        const search = $(".catalog-search input").value.trim();
        if (search) params.set("q", search);
        if (state.discoveryFilter) params.set("category", state.discoveryFilter);
      }
      return api(source.path + (params.size ? "?" + params : ""));
    }));
    if (state.sharingPage !== current) return;
    sources.forEach((source, index) => {
      const result = results[index];
      source.cursor = result.next_cursor;
      for (const entry of result.items) renderSharingRow(page, source, entry);
      $(source.empty).classList.toggle("hidden", $(source.list).childElementCount > 0);
    });
    setMessage("#sharing-status", "");
  } catch (error) {
    if (state.sharingPage === current) setMessage("#sharing-status", apiErrorMessage(error), true);
  } finally {
    if (state.sharingPage === current) {
      current.loading = false;
      $("#sharing-more").disabled = false;
      $("#sharing-more").classList.toggle("hidden", !current.sources.some((source) => source.cursor));
    }
  }
}

async function requestPublicationAccess(pub) {
  const purpose = window.prompt("Tell the publisher why you need access to this file:");
  if (!purpose?.trim()) return;
  try {
    await api("/publications/" + pub.id + "/requests", { method: "POST", body: JSON.stringify({ purpose: purpose.trim() }) });
    setAppMessage("Access request sent to the publisher.");
  } catch (error) {
    if (error.code === "recipient_key_required") $("#discover-key-setup").classList.remove("hidden");
    throw error;
  }
}

async function changeRequest(request, action) {
  const options = { method: "POST" };
  if (action === "approve") {
    const password = await confirmActionPassword("Approve access request");
    if (password === null || !state.username) return;
    const key = state.approvalKeys.get(request.id) || crypto.randomUUID();
    state.approvalKeys.set(request.id, key);
    options.headers = { "Idempotency-Key": key };
    options.body = JSON.stringify({ password });
  }
  await api("/requests/" + request.id + "/" + action, options);
  state.approvalKeys.delete(request.id);
  if (action === "approve") setAppMessage("Access approved. Send the encrypted key package to the requester.");
  await loadSharingPage("requests");
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = element("a", "");
  link.href = url;
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function exportPackage(grantId, copy) {
  const pkg = await api("/grants/" + grantId + "/export-key");
  const content = JSON.stringify(pkg, null, 2);
  if (!copy) {
    downloadBlob(new Blob([content], { type: "application/json" }), "securebox-access.sbkey");
    return;
  }
  try {
    await navigator.clipboard.writeText(content);
    setAppMessage("Encrypted key package copied. Send it by email or WhatsApp.");
  } catch (_) {
    throw new UserFacingError("Clipboard access is unavailable. Download the encrypted key package instead.");
  }
}

function renderItem(item) {
  const row = document.createElement("tr");
  addCell(row, item.name);
  addCell(row, item.status === "metadata_unavailable" ? "—" : item.kind === "profile" ? "Profile" : item.name.split(".").pop().toUpperCase());
  addCell(row, formatSize(item.size_bytes));
  const statusCell = addCell(row, "");
  const badge = document.createElement("span");
  badge.className = `status-pill ${item.status}`;
  badge.textContent = ({ queued: "Waiting", processing: "Processing", complete: "Ready", failed: "Needs attention", metadata_unavailable: "Metadata unavailable" })[item.status] || "Available";
  statusCell.appendChild(badge);
  if (item.status === "failed" || item.status === "metadata_unavailable") {
    const detail = document.createElement("span");
    detail.className = "helper";
    detail.textContent = item.error_message || (item.status === "metadata_unavailable" ? "The file remains encrypted, but its metadata could not be read." : "This item could not be processed. Delete it and upload it again.");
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


function defaultCategory(item) {
  if (item.content_type === "application/pdf") return "research_paper";
  if (item.content_type.startsWith("image/")) return "image";
  if (item.content_type.startsWith("video/")) return "video";
  if (item.name.toLowerCase().endsWith(".xlsx")) return "dataset";
  return "document";
}

function setPublicationFields(enabled) {
  $("#publication-fields").classList.toggle("hidden", !enabled);
  $("#publication-title").required = enabled;
  $("#publication-description").required = enabled;
}

async function openItemDetails(item, knownPublication) {
  const detail = { item, publication: null, opener: document.activeElement };
  state.detail = detail;
  $("#item-detail-title").textContent = item.name;
  $("#item-detail-meta").textContent = [item.kind === "profile" ? "Private profile" : item.content_type,
    formatSize(item.size_bytes), item.status.replaceAll("_", " ")].join(" · ");
  $("#publish-enabled").checked = false;
  $("#publish-enabled").disabled = true;
  $("#save-publication").disabled = true;
  setPublicationFields(false);
  setMessage("#publication-message", "");
  $("#signature-tools").classList.toggle("hidden", item.content_type !== "application/pdf");
  $("#signature-reason").value = "";
  $("#signature-verification").classList.add("hidden");
  if (item.content_type === "application/pdf") loadSigningControls(detail);
  $("#owner-key-status").replaceChildren();
  $("#generate-encryption-key").disabled = true;
  $("#item-detail-panel").classList.remove("hidden");
  $("#close-item-detail").focus();
  loadOwnerKeys(detail);

  if (item.kind !== "file" || item.status !== "complete") return;
  try {
    const publication = knownPublication ?? (await api("/me/publications?item_id=" + item.id)).items[0];
    if (state.detail !== detail) return;
    detail.publication = publication;
    $("#publication-title").value = publication?.title ?? item.name.replace(/\.[^.]+$/, "");
    $("#publication-description").value = publication?.description ?? "";
    $("#publication-category").value = publication?.category ?? defaultCategory(item);
    $("#publication-keywords").value = publication?.keywords.join(", ") ?? "";
    const published = publication?.status === "published";
    $("#publish-enabled").checked = published;
    $("#publish-enabled").disabled = false;
    $("#save-publication").disabled = false;
    setPublicationFields(published);
  } catch (error) {
    if (state.detail === detail) setMessage("#publication-message", apiErrorMessage(error), true);
  }
}

async function saveItemPublication(event) {
  event.preventDefault();
  const detail = state.detail;
  const button = $("#save-publication");
  if (!detail || button.disabled) return;
  button.disabled = true;
  setMessage("#publication-message", "");
  try {
    const existing = detail.publication;
    const path = "/publications" + (existing ? "/" + existing.id : "");
    if (!$("#publish-enabled").checked) {
      if (existing?.status !== "published") return;
      await api(path, { method: "DELETE" });
      detail.publication = { ...existing, status: "unpublished" };
    } else {
      const payload = {
        title: $("#publication-title").value.trim(),
        description: $("#publication-description").value.trim(),
        category: $("#publication-category").value,
        keywords: $("#publication-keywords").value.split(",").map((word) => word.trim()).filter(Boolean),
        status: "published",
      };
      if (!existing) payload.item_id = detail.item.id;
      detail.publication = await api(path, { method: existing ? "PATCH" : "POST", body: JSON.stringify(payload) });
    }
    if (state.detail !== detail) return;
    setMessage("#publication-message", detail.publication.status === "published"
      ? "Publication saved to Discover." : "Publication withdrawn from Discover.");
    await loadSharingPage(state.workspacePage);
  } catch (error) {
    if (state.detail === detail) setMessage("#publication-message", apiErrorMessage(error), true);
  } finally {
    if (state.detail === detail) button.disabled = false;
  }
}

async function loadOwnerKeys(detail) {
  const list = $("#owner-key-status");
  try {
    const keys = await api("/me/keys?purpose=encryption");
    if (state.detail !== detail) return;
    list.replaceChildren();
    for (const key of keys) {
      const row = element("div", "key-status-row");
      row.append(element("span", "", "Encryption · " + key.status + " · " + key.fingerprint));
      if (key.status === "active") row.append(sharingAction("Revoke", async () => {
        const password = await confirmActionPassword("Revoke encryption key");
        if (password === null || state.detail !== detail) return;
        try {
          await api("/me/keys/" + key.id + "/revoke", { method: "POST", body: JSON.stringify({ password }) });
          await loadOwnerKeys(detail);
          if (state.detail === detail) setMessage("#publication-message", "Encryption key revoked.");
        } catch (error) {
          if (state.detail === detail) setMessage("#publication-message", apiErrorMessage(error), true);
        }
      }, true));
      list.append(row);
    }
    if (!keys.length) list.append(element("p", "helper", "No encryption key has been registered."));
    const active = keys.some((key) => key.status === "active");
    $("#generate-encryption-key").disabled = active;
  } catch (error) {
    if (state.detail !== detail) return;
    list.replaceChildren(element("p", "message error", apiErrorMessage(error)));
    $("#generate-encryption-key").disabled = false;
  }
}

async function loadSigningControls(detail) {
  const keyList = $("#signing-key-status");
  const artifactList = $("#signed-artifacts");
  const signButton = $("#sign-pdf");
  signButton.disabled = detail.item.status !== "complete";
  setMessage("#signature-status", "Loading signing keys and signed copies...");
  keyList.replaceChildren();
  artifactList.replaceChildren();
  try {
    const keys = await api("/me/keys?purpose=signing");
    if (state.detail !== detail) return;
    keyList.replaceChildren();
    for (const key of keys) {
      const row = element("div", "key-status-row");
      row.append(element("span", "", "Signing · " + key.status + " · " + key.fingerprint));
      if (key.status === "active") row.append(createAction("Revoke", async () => {
        const password = await confirmActionPassword("Revoke signing key");
        if (password === null || state.detail !== detail) return;
        try {
          await api("/me/keys/" + key.id + "/revoke", { method: "POST", body: JSON.stringify({ password }) });
          await loadSigningControls(detail);
          if (state.detail === detail) setMessage("#signature-status", "Signing key revoked. Existing signatures remain verifiable and will show this key status.");
        } catch (error) {
          if (state.detail === detail) setMessage("#signature-status", apiErrorMessage(error), true);
        }
      }, true));
      keyList.append(row);
    }
    if (!keys.length) keyList.append(element("p", "helper", "No signing key has been registered."));
    const active = keys.some((key) => key.status === "active");
    $("#setup-signing-key").disabled = active;
    signButton.disabled = detail.item.status !== "complete" || !active;
    const artifacts = detail.item.status === "complete"
      ? await api("/items/" + encodeURIComponent(detail.item.id) + "/signatures")
      : [];
    if (state.detail !== detail) return;
    artifactList.replaceChildren();
    for (const artifact of artifacts) {
      const row = element("div", "key-status-row");
      const created = new Date(artifact.created_at).toLocaleString();
      row.append(element("span", "", `${created} · ${artifact.signer_fingerprint.slice(0, 16)}${artifact.reason ? " · " + artifact.reason : ""}`));
      row.append(
        createAction("Download", () => downloadSignature(detail, artifact)),
        createAction("Verify", () => verifySignature(detail, artifact)),
      );
      artifactList.append(row);
    }
    if (!artifacts.length) artifactList.append(element("p", "helper", "No signed copies have been created."));
    setMessage("#signature-status", detail.item.status === "complete"
      ? "Signed copies are stored encrypted and can be downloaded or verified here."
      : "Finish processing this PDF before signing it.");
  } catch (error) {
    if (state.detail !== detail) return;
    keyList.replaceChildren(element("p", "message error", apiErrorMessage(error)));
    $("#setup-signing-key").disabled = false;
    signButton.disabled = true;
    setMessage("#signature-status", apiErrorMessage(error), true);
  }
}

async function setupSigningKey(button, detail) {
  const generation = state.sessionGeneration;
  const password = await confirmActionPassword("Set up signing key");
  if (password === null || generation !== state.sessionGeneration || state.detail !== detail) return;
  button.disabled = true;
  try {
    await api("/me/keys", { method: "POST", body: JSON.stringify({ password, purpose: "signing" }) });
    if (generation !== state.sessionGeneration || state.detail !== detail) return;
    setMessage("#signature-status", "Signing key is ready.");
    await loadSigningControls(detail);
  } catch (error) {
    if (generation !== state.sessionGeneration || state.detail !== detail) return;
    setMessage("#signature-status", apiErrorMessage(error), true);
    button.disabled = false;
  }
}

async function signCurrentPdf(button) {
  const detail = state.detail;
  if (!detail || detail.item.status !== "complete" || button.disabled) return;
  const generation = state.sessionGeneration;
  const password = await confirmActionPassword("Sign PDF");
  if (password === null || generation !== state.sessionGeneration || state.detail !== detail) return;
  button.disabled = true;
  setMessage("#signature-status", "Signing PDF...");
  try {
    await api("/items/" + encodeURIComponent(detail.item.id) + "/signatures", {
      method: "POST",
      body: JSON.stringify({ password, reason: $("#signature-reason").value.trim() }),
    });
    if (generation !== state.sessionGeneration || state.detail !== detail) return;
    setMessage("#signature-status", "Signed copy created.");
    await loadSigningControls(detail);
  } catch (error) {
    if (generation !== state.sessionGeneration || state.detail !== detail) return;
    setMessage("#signature-status", apiErrorMessage(error), true);
    button.disabled = false;
  }
}

async function downloadSignature(detail, artifact) {
  try {
    const response = await api("/signatures/" + artifact.id + "/download", { raw: true });
    const stem = detail.item.name.replace(/\.[^.]+$/, "");
    downloadBlob(await response.blob(), `${stem}-signed.pdf`);
  } catch (error) {
    if (state.detail === detail) setMessage("#signature-status", apiErrorMessage(error), true);
  }
}

async function verifySignature(detail, artifact) {
  const result = $("#signature-verification");
  try {
    const report = await api("/signatures/" + artifact.id + "/verify");
    if (state.detail !== detail) return;
    const signer = report.signer;
    const trusted = signer?.identity_status === "known_securebox_key" && signer.key_status === "active";
    result.dataset.status = report.status === "valid" && !trusted ? "valid-but-untrusted" : report.status;
    const identity = signer
      ? `${signer.claimed_name || "Signer"} · ${signer.identity_status} · key ${signer.key_status}`
      : "No signer information";
    result.textContent = `${report.status.toUpperCase()} · ${report.digest_match === true ? "document digest matches" : "document digest does not match"} · ${identity}${report.trusted_timestamp ? " · trusted timestamp" : " · no trusted timestamp"}`;
    result.classList.remove("hidden");
  } catch (error) {
    if (state.detail === detail) setMessage("#signature-status", apiErrorMessage(error), true);
  }
}

async function setupEncryptionKey(button, detail = null) {
  const generation = state.sessionGeneration;
  const password = await confirmActionPassword("Set up encryption key");
  if (password === null || generation !== state.sessionGeneration) return;
  const message = detail ? "#publication-message" : "#app-message";
  button.disabled = true;
  try {
    await api("/me/keys", { method: "POST", body: JSON.stringify({ password, purpose: "encryption" }) });
    if (generation !== state.sessionGeneration || (detail && state.detail !== detail)) return;
    setMessage(message, "Encryption key is ready.");
    $("#discover-key-setup").classList.add("hidden");
    if (detail) await loadOwnerKeys(detail);
    else button.disabled = false;
  } catch (error) {
    if (generation !== state.sessionGeneration || (detail && state.detail !== detail)) return;
    setMessage(message, apiErrorMessage(error), true);
    button.disabled = false;
  }
}

function openSharedDetails(entry) {
  closeSharedDetails();
  state.sharedDetail = { entry, opener: document.activeElement };
  $("#shared-detail-title").textContent = entry.title;
  $("#shared-detail-meta").textContent = entry.content_type;
  $("#shared-signature-tools").classList.toggle("hidden", entry.content_type !== "application/pdf");
  $("#shared-detail-panel").classList.remove("hidden");
  $("#close-shared-detail").focus();
}

function closeSharedDetails() {
  const detail = state.sharedDetail;
  state.sharedDetail = null;
  $("#shared-detail-panel").classList.add("hidden");
  $("#shared-content-viewer").replaceChildren();
  $("#shared-content-viewer").classList.add("hidden");
  $("#open-shared-content").disabled = false;
  setMessage("#shared-content-message", "");
  if (detail?.url) URL.revokeObjectURL(detail.url);
  if (detail?.opener?.isConnected) detail.opener.focus();
}

async function openSharedContent() {
  const detail = state.sharedDetail;
  if (!detail) return;
  const { entry } = detail;
  const button = $("#open-shared-content");
  const viewer = $("#shared-content-viewer");
  viewer.replaceChildren();
  viewer.classList.add("hidden");
  if (detail.url) URL.revokeObjectURL(detail.url);
  detail.url = "";
  button.disabled = true;
  setMessage("#shared-content-message", "Opening authorized content…");
  try {
    const response = await api("/grants/" + entry.id + "/content", { raw: true });
    const content = await response.blob();
    if (state.sharedDetail !== detail) return;
    const url = URL.createObjectURL(content);
    detail.url = url;
    const filename = /filename\*=UTF-8''([^;]+)/i.exec(response.headers.get("Content-Disposition") || "");
    const download = element("a", "button outline small shared-download", "Download authorized copy");
    download.href = url;
    download.download = filename ? decodeURIComponent(filename[1]) : "securebox-download";
    viewer.append(download);
    if (content.type === "application/pdf") {
      const preview = element("a", "button outline small shared-download", "Open PDF in a new tab");
      preview.href = url;
      preview.target = "_blank";
      preview.rel = "noopener noreferrer";
      viewer.append(preview);
    } else if (["image/jpeg", "image/png", "video/mp4"].includes(content.type)) {
      const preview = document.createElement(content.type === "video/mp4" ? "video" : "img");
      if (preview.tagName === "VIDEO") preview.controls = true;
      else preview.alt = entry.title;
      preview.src = url;
      viewer.append(preview);
    }
    viewer.classList.remove("hidden");
    setMessage("#shared-content-message", "");
  } catch (error) {
    if (state.sharedDetail === detail) setMessage("#shared-content-message", apiErrorMessage(error), true);
  } finally {
    if (state.sharedDetail === detail) button.disabled = false;
  }
}

function closeItemDetails() {
  const detail = state.detail;
  state.detail = null;
  $("#item-detail-panel").classList.add("hidden");
  if (detail?.opener?.isConnected) detail.opener.focus();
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
    const heading = document.querySelector(".page-panel:not(.hidden) h1, .page-panel:not(.hidden) h2");
    if (heading) {
      heading.tabIndex = -1;
      heading.focus({ preventScroll: true });
    }
  });
});
$("#publish-enabled").addEventListener("change", (event) => setPublicationFields(event.currentTarget.checked));
$("#publication-form").addEventListener("submit", saveItemPublication);
$("#close-item-detail").addEventListener("click", closeItemDetails);
$("#close-item-detail-footer").addEventListener("click", closeItemDetails);
$("#item-detail-panel").addEventListener("click", (event) => { if (event.target === $("#item-detail-panel")) closeItemDetails(); });

$("#generate-encryption-key").addEventListener("click", (event) => setupEncryptionKey(event.currentTarget, state.detail));
$("#setup-signing-key").addEventListener("click", (event) => setupSigningKey(event.currentTarget, state.detail));
$("#sign-pdf").addEventListener("click", (event) => signCurrentPdf(event.currentTarget));
$("#discover-key-setup").addEventListener("click", (event) => setupEncryptionKey(event.currentTarget));
$("#open-shared-content").addEventListener("click", openSharedContent);
$("#close-shared-detail").addEventListener("click", closeSharedDetails);
$("#close-shared-detail-footer").addEventListener("click", closeSharedDetails);
$("#shared-detail-panel").addEventListener("click", (event) => { if (event.target === $("#shared-detail-panel")) closeSharedDetails(); });
$("#sharing-refresh").addEventListener("click", () => loadSharingPage(state.workspacePage));
$("#sharing-more").addEventListener("click", () => loadSharingPage(state.workspacePage, true));

let catalogSearchTimer;
$(".catalog-search input").addEventListener("input", () => {
  clearTimeout(catalogSearchTimer);
  state.sharingPage = null;
  $("#sharing-more").classList.add("hidden");
  catalogSearchTimer = setTimeout(() => loadSharingPage("explore"), 300);
});
document.querySelectorAll(".filter-chip").forEach((button) => button.addEventListener("click", () => {
  clearTimeout(catalogSearchTimer);
  document.querySelectorAll(".filter-chip").forEach((candidate) => {
    candidate.classList.toggle("active", candidate === button);
    candidate.setAttribute("aria-pressed", String(candidate === button));
  });
  state.discoveryFilter = button.dataset.category;
  loadSharingPage("explore");
}));
$("#import-package-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const input = $("#access-package-input");
  const button = event.currentTarget.querySelector("button");
  const generation = state.sessionGeneration;
  button.disabled = true;
  setMessage("#import-package-message", "");
  try {
    const data = JSON.parse(input.value);
    await api("/grants/import-key", { method: "POST", body: JSON.stringify(data) });
    input.value = "";
    setMessage("#import-package-message", "Key package imported. Shared content is listed below.");
    await loadSharingPage("shared");
  } catch (error) {
    if (generation === state.sessionGeneration) setMessage("#import-package-message",
      error instanceof SyntaxError ? "Paste the JSON from the encrypted key package." : apiErrorMessage(error), true);
  } finally {
    button.disabled = false;
  }
});

function showWorkspacePage(page) {
  state.workspacePage = page;
  state.sharingPage = null;
  setAppMessage("");
  $("#sharing-controls").classList.toggle("hidden", !sharingLists[page]);
  $("#sharing-more").classList.add("hidden");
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
  loadSharingPage(page);
}
const navTrigger = $("#nav-trigger");
const workspaceNav = $("#workspace-nav");
const navBackdrop = $("#nav-backdrop");
function setWorkspaceNav(open) {
  const restoreFocus = !open && workspaceNav.contains(document.activeElement);
  navTrigger.setAttribute("aria-expanded", String(open));
  navTrigger.setAttribute("aria-label", open ? "Close navigation" : "Open navigation");
  workspaceNav.classList.toggle("nav--active", open);
  workspaceNav.inert = !open;
  navBackdrop.classList.toggle("hidden", !open);
  document.body.classList.toggle("nav-open", open);
  if (open) workspaceNav.querySelector(".sidebar-link.active")?.focus();
  else if (restoreFocus) navTrigger.focus();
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
  if ($("#password-dialog").open) return;
  if (event.key === "Escape" && !$("#compare-panel").classList.contains("hidden")) closeComparison();
  if (event.key === "Escape" && !$("#item-detail-panel").classList.contains("hidden")) closeItemDetails();
  if (event.key === "Escape" && !$("#shared-detail-panel").classList.contains("hidden")) closeSharedDetails();
});
$("#run-benchmark").addEventListener("click", runBenchmark);
$("#load-profile-compare").addEventListener("click", async () => {
  closeComparison();
  showWorkspacePage("profile");
  await loadProfile();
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
