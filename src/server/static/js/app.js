// Vanilla JS progressive enhancement, per AI.md PART 16 "JavaScript
// Structure": ONE file, no framework, no build step. Every feature this
// file touches already works without JavaScript (native form POSTs,
// server-rendered success states) — this only improves the experience.
// All behavior hooks use data-js-* attributes, never inline onclick.
(function () {
  "use strict";

  function labelOf(button) {
    return button.tagName === "INPUT" ? button.value : button.textContent;
  }

  function setLabel(button, text) {
    if (button.tagName === "INPUT") button.value = text;
    else button.textContent = text;
  }

  function setFormBusy(form, busy) {
    Array.from(form.elements).filter(function (element) { return element.type === "submit"; }).forEach(function (button) {
      if (busy) {
        if (button.dataset.idleText === undefined) button.dataset.idleText = labelOf(button);
        var loadingScript = document.querySelector("script[data-loading-label]");
        var loadingText = button.dataset.loadingText || (loadingScript && loadingScript.dataset.loadingLabel) || "Loading...";
        button.dataset.loadingText = loadingText;
        var width = button.getBoundingClientRect().width;
        if (width > 0) button.style.setProperty("--btn-hold-width", Math.ceil(width) + "px");
        button.setAttribute("aria-busy", "true");
        button.setAttribute("aria-disabled", "true");
        setLabel(button, loadingText);
      } else {
        button.removeAttribute("aria-busy");
        button.removeAttribute("aria-disabled");
        if (button.dataset.idleText !== undefined) {
          setLabel(button, button.dataset.idleText);
          delete button.dataset.idleText;
        }
        button.style.removeProperty("--btn-hold-width");
      }
    });
    if (busy) form.dataset.submitting = "true";
    else delete form.dataset.submitting;
  }

  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    if (form.method === "dialog") return;
    if (form.dataset.submitting) {
      event.preventDefault();
      event.stopImmediatePropagation();
      return;
    }
    setFormBusy(form, true);
  }, true);

  window.addEventListener("pageshow", function (event) {
    if (event.persisted) {
      document.querySelectorAll("form[data-submitting]").forEach(function (form) {
        setFormBusy(form, false);
      });
    }
  });

  function cacheOfflineStrings() {
    var element = document.getElementById("offline-strings");
    if (!element || !window.caches || typeof window.Response !== "function") return;
    var strings = {
      lang: element.getAttribute("data-lang") || "en",
      dir: element.getAttribute("data-dir") || "ltr",
      title: element.getAttribute("data-title") || "Offline",
      heading: element.getAttribute("data-heading") || "You are offline",
      message: element.getAttribute("data-message") || "This page could not be loaded and no cached copy is available. Check your connection and try again."
    };
    window.caches.open("shortner-offline-strings").then(function (cache) {
      return cache.put("/offline-strings.json", new Response(JSON.stringify(strings), {
        headers: { "Content-Type": "application/json" }
      }));
    }).catch(function () { return null; });
  }

  cacheOfflineStrings();

  function registerServiceWorker() {
    var installButton = document.querySelector("[data-install-action]");
    var updateBanner = null;
    var offlineIndicator = document.getElementById("offline-indicator");
    var installPrompt = null;
    var updateAccepted = false;
    var reloading = false;
    function reloadOnce() {
      if (reloading) return;
      reloading = true;
      window.location.reload();
    }
    function isInstalledApp() {
      return window.matchMedia("(display-mode: standalone)").matches || window.navigator.standalone === true;
    }
    function createUpdateBanner() {
      var dock = document.getElementById("banner-dock");
      if (!dock) return null;
      var existing = dock.querySelector("[data-update-banner]");
      if (existing) return existing;
      var labels = dock.dataset;
      var banner = document.createElement("div");
      banner.className = "site-banner site-banner-info";
      banner.setAttribute("data-update-banner", "");
      banner.setAttribute("role", "status");
      banner.setAttribute("aria-live", "polite");
      var label = document.createElement("p");
      label.textContent = labels.updateAvailable;
      var updateButton = document.createElement("button");
      updateButton.type = "button";
      updateButton.className = "btn btn-primary btn-sm";
      updateButton.setAttribute("data-js-action", "update-app");
      updateButton.textContent = labels.updateNow;
      updateButton.addEventListener("click", updateApp);
      var laterButton = document.createElement("button");
      laterButton.type = "button";
      laterButton.className = "btn btn-secondary btn-sm";
      laterButton.setAttribute("data-js-action", "dismiss-update");
      laterButton.textContent = labels.updateLater;
      laterButton.addEventListener("click", function () { banner.hidden = true; });
      banner.append(label, updateButton, laterButton);
      dock.appendChild(banner);
      return banner;
    }
    function showWaitingUpdate(registration) {
      if (!registration.waiting || !navigator.serviceWorker.controller) return;
      if (!isInstalledApp()) {
        registration.waiting.postMessage({ type: "SKIP_WAITING" });
        return;
      }
      updateBanner = createUpdateBanner();
      if (updateBanner) updateBanner.hidden = false;
    }
    function updateApp() {
      updateAccepted = true;
      if (updateBanner) updateBanner.hidden = true;
      navigator.serviceWorker.ready.then(function (registration) {
        if (registration.waiting) {
          registration.waiting.postMessage({ type: "SKIP_WAITING" });
          window.setTimeout(reloadOnce, 5000);
        } else {
          reloadOnce();
        }
      }, reloadOnce);
    }
    function updateOnlineState() {
      if (offlineIndicator) offlineIndicator.hidden = navigator.onLine;
    }
    updateOnlineState();
    window.addEventListener("online", updateOnlineState);
    window.addEventListener("offline", updateOnlineState);
    if (installButton) {
      window.addEventListener("beforeinstallprompt", function (event) {
        event.preventDefault();
        installPrompt = event;
        installButton.hidden = false;
      });
      window.addEventListener("appinstalled", function () {
        installPrompt = null;
        installButton.hidden = true;
      });
      installButton.addEventListener("click", function () {
        if (!installPrompt) return;
        installPrompt.prompt();
        installPrompt.userChoice.then(function () {
          installPrompt = null;
          installButton.hidden = true;
        });
      });
    }
    if (window.location.protocol !== "https:" || !("serviceWorker" in navigator)) return;
    navigator.serviceWorker.addEventListener("controllerchange", function () {
      if (updateAccepted) reloadOnce();
    });
    window.addEventListener("load", function () {
      navigator.serviceWorker.register("/sw.js", { scope: "/" }).then(function (registration) {
        var variantTag = document.querySelector('meta[name="offline-variant"]');
        if (navigator.onLine && variantTag) {
          var variant = variantTag.getAttribute("content") || "";
          if (/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(variant)) {
            navigator.serviceWorker.ready.then(function (readyRegistration) {
              var worker = navigator.serviceWorker.controller || readyRegistration.active;
              if (worker) worker.postMessage({ type: "OFFLINE_VARIANT", variant: variant });
            }).catch(function () { return null; });
          }
        }
        window.setInterval(function () {
          registration.update().catch(function () { return null; });
        }, 60 * 60 * 1000);
        showWaitingUpdate(registration);
        registration.addEventListener("updatefound", function () {
          var worker = registration.installing;
          if (!worker) return;
          worker.addEventListener("statechange", function () {
            if (worker.state === "installed" && navigator.serviceWorker.controller) {
              showWaitingUpdate(registration);
            }
          });
        });
      }).catch(function () {
        return null;
      });
    });
  }

  // Announces a message to assistive technology through the polite live
  // region rendered by every page layout. Screen readers read the new
  // text without moving focus; sighted users are unaffected.
  function announce(message) {
    var region = document.getElementById("live-region");
    if (!region) {
      return;
    }
    region.textContent = "";
    window.setTimeout(function () {
      region.textContent = message;
    }, 50);
  }

  var toastCounter = 0;
  var toastQueue = [];
  var activeToasts = new Map();
  var maxVisibleToasts = 5;

  function containerLabel(element, name) {
    var container = document.getElementById("toast-container");
    return (container && container.getAttribute(name)) || element.getAttribute(name) || "";
  }

  function toastDuration(kind) {
    if (kind === "error") return 0;
    var container = document.getElementById("toast-container");
    var configured = Number(container && container.getAttribute(kind === "warning" ? "data-toast-warning-duration" : "data-toast-duration"));
    var fallback = kind === "warning" ? 5 : 3;
    return Number.isFinite(configured) && configured >= 0 ? configured * 1000 : fallback * 1000;
  }

  function renderToast(item) {
    var container = document.getElementById("toast-container");
    if (!container) return;
    var toast = document.createElement("div");
    toast.className = "toast toast-" + item.kind;
    toast.setAttribute("role", item.kind === "error" || item.kind === "warning" ? "alert" : "status");
    toast.setAttribute("aria-live", "polite");
    toast.setAttribute("data-toast-id", item.id);
    var icon = document.createElement("span");
    icon.className = "toast-icon";
    icon.setAttribute("aria-hidden", "true");
    icon.textContent = { success: "✓", error: "×", warning: "⚠", info: "ℹ" }[item.kind] || "ℹ";
    var text = document.createElement("span");
    text.className = "toast-message";
    text.textContent = item.message;
    var close = document.createElement("button");
    close.className = "toast-close";
    close.type = "button";
    close.setAttribute("aria-label", container.getAttribute("data-dismiss-label") || "");
    close.textContent = "×";
    toast.appendChild(icon);
    toast.appendChild(text);
    toast.appendChild(close);
    var progress = document.createElement("div");
    progress.className = "toast-progress";
    toast.appendChild(progress);
    container.insertBefore(toast, container.firstChild);
    item.element = toast;
    item.remaining = item.duration;
    item.startedAt = Date.now();
    activeToasts.set(item.id, item);
    if (item.duration > 0) {
      item.timer = window.setTimeout(function () { dismissToast(item.id); }, item.duration);
    } else {
      progress.hidden = true;
    }
    toast.addEventListener("mouseenter", function () {
      if (!item.timer) return;
      window.clearTimeout(item.timer);
      item.timer = null;
      item.remaining = Math.max(0, item.remaining - (Date.now() - item.startedAt));
      toast.classList.add("is-paused");
    });
    toast.addEventListener("mouseleave", function () {
      if (item.duration <= 0 || item.timer) return;
      item.startedAt = Date.now();
      toast.classList.remove("is-paused");
      item.timer = window.setTimeout(function () { dismissToast(item.id); }, item.remaining);
    });
    toast.addEventListener("click", function (event) {
      event.preventDefault();
      dismissToast(item.id);
    });
  }

  function showToast(message, kind) {
    var container = document.getElementById("toast-container");
    if (!container) return null;
    var type = ["success", "error", "warning", "info"].indexOf(kind) >= 0 ? kind : "info";
    var item = { id: "toast-" + (++toastCounter), message: String(message), kind: type,
      duration: toastDuration(type) };
    if (activeToasts.size >= maxVisibleToasts) toastQueue.push(item);
    else renderToast(item);
    return item.id;
  }

  function dismissToast(id) {
    var item = activeToasts.get(id);
    if (!item) {
      var queued = toastQueue.findIndex(function (candidate) { return candidate.id === id; });
      if (queued >= 0) toastQueue.splice(queued, 1);
      return;
    }
    if (item.timer) window.clearTimeout(item.timer);
    item.element.remove();
    activeToasts.delete(id);
    if (toastQueue.length > 0) renderToast(toastQueue.shift());
  }

  function dismissAllToasts() {
    activeToasts.forEach(function (item) {
      if (item.timer) window.clearTimeout(item.timer);
      item.element.remove();
    });
    activeToasts.clear();
    toastQueue = [];
  }

  window.showToast = showToast;
  window.dismissToast = dismissToast;
  window.dismissAllToasts = dismissAllToasts;

  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") {
      var container = document.getElementById("toast-container");
      var topToast = container && container.firstElementChild;
      if (topToast) dismissToast(topToast.getAttribute("data-toast-id"));
    }
  });

  function copyToClipboard(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text);
    }
    var input = document.createElement("textarea");
    input.value = text;
    input.setAttribute("readonly", "");
    input.className = "visually-hidden";
    document.body.appendChild(input);
    input.select();
    try {
      document.execCommand("copy");
    } catch (err) {
      /* best-effort fallback only */
    }
    document.body.removeChild(input);
    return Promise.resolve();
  }

  function enhanceVisibleTokenCopy() {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") return;
    document.querySelectorAll("[data-js-copy-visible-token][hidden]").forEach(function (button) {
      button.hidden = false;
    });
  }

  // Enhances the server-rendered theme form while preserving its POST fallback.
  var themes = ["dark", "light", "auto"];

  function nextTheme(theme) {
    return themes[(themes.indexOf(theme) + 1) % themes.length];
  }

  document.querySelectorAll(".theme-toggle-form").forEach(function (form) {
    form.addEventListener("submit", async function (event) {
      event.preventDefault();
      var live = (document.documentElement.className.match(/\btheme-(dark|light|auto)\b/) || [])[1] || "dark";
      var next = nextTheme(live);
      form.elements.theme.value = next;
      try {
        var response = await fetch(form.action, {
          method: "POST",
          body: new FormData(form),
          credentials: "same-origin",
          redirect: "manual"
        });
        if (!response.ok && response.status !== 303 && response.type !== "opaqueredirect") throw new Error(String(response.status));
        themes.forEach(function (theme) { document.documentElement.classList.remove("theme-" + theme); });
        document.documentElement.classList.add("theme-" + next);
        form.elements.theme.value = nextTheme(next);
      } catch (_) {
        form.submit();
      }
    });
  });

  function openDialog(id) {
    var dialog = document.getElementById(id);
    if (dialog && typeof dialog.showModal === "function") {
      dialog.showModal();
    }
  }

  function closeDialog(dialog) {
    if (dialog && typeof dialog.close === "function") {
      dialog.close();
    }
  }

  function enhanceNavigation() {
    var nav = document.getElementById("navigation");
    if (!nav) return;
    function updateCollapsedState() {
      if (!nav) return;
      var wide = window.matchMedia("(min-width: 768px)").matches;
      document.documentElement.classList.toggle("nav-collapsed", wide && nav.scrollWidth > nav.clientWidth);
    }
    updateCollapsedState();
    window.addEventListener("resize", updateCollapsedState);
    if (window.ResizeObserver && nav) {
      new ResizeObserver(updateCollapsedState).observe(nav);
    }
  }

  enhanceNavigation();

  document.querySelectorAll("[data-js-cookie-preferences]").forEach(function (link) {
    link.addEventListener("click", function (event) {
      var dialog = document.getElementById("cookie-preferences-modal");
      if (!dialog || typeof dialog.showModal !== "function") return;
      event.preventDefault();
      dialog.showModal();
    });
  });

  document.addEventListener("click", function (event) {
    var el = event.target.closest("[data-js-action], [data-js-copy], [data-js-copy-visible-token]");
    if (!el) {
      return;
    }
    var action = el.getAttribute("data-js-action") || "";

    switch (action) {
      case "close-dialog":
        closeDialog(el.closest("dialog"));
        break;
      default:
        break;
    }

    if (el.hasAttribute("data-js-copy") || el.hasAttribute("data-js-copy-visible-token")) {
      var visibleToken = el.hasAttribute("data-js-copy-visible-token");
      var tokenCode = visibleToken ? el.parentElement.querySelector(".copy-value") : null;
      var value = visibleToken && tokenCode ? tokenCode.textContent.trim() : el.getAttribute("data-copy");
      copyToClipboard(value).then(function () {
        var copied = containerLabel(el, "data-copied-label");
        var copyText = el.querySelector(".copy-text");
        var originalText = copyText ? copyText.textContent : "";
        el.classList.add("is-copied");
        if (copyText) copyText.textContent = copied;
        window.setTimeout(function () {
          el.classList.remove("is-copied");
          if (copyText) copyText.textContent = originalText;
        }, 2000);
        showToast(copied, "success");
        announce(copied);
      }, function () {
        var failed = containerLabel(el, "data-copy-failed-label");
        showToast(failed, "error");
        announce(failed);
      });
    }
  });

  document.addEventListener("DOMContentLoaded", function () {
    registerServiceWorker();
    enhanceVisibleTokenCopy();
  });
})();
