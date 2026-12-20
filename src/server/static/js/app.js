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
        var loadingText = button.dataset.loadingText || (loadingScript && loadingScript.dataset.loadingLabel) || "";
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
      title: element.getAttribute("data-title") || "",
      heading: element.getAttribute("data-heading") || "",
      message: element.getAttribute("data-message") || "",
      reload: element.getAttribute("data-reload") || ""
    };
    window.caches.open("qurvynex-offline-strings").then(function (cache) {
      return cache.put("/offline-strings.json", new Response(JSON.stringify(strings), {
        headers: { "Content-Type": "application/json" }
      }));
    }).catch(function () { return null; });
  }

  function isInstalledApp() {
    return window.matchMedia("(display-mode: standalone)").matches || window.navigator.standalone === true;
  }

  function serviceWorkerRequired() {
    return document.querySelector('meta[name="service-worker"][content="required"]') !== null;
  }

  function serviceWorkerURL() {
    var manifest = document.querySelector('link[rel="manifest"]');
    return new URL("sw.js", manifest ? manifest.href : window.location.href);
  }

  function removeServiceWorkers() {
    var workerURL = serviceWorkerURL();
    var scope = new URL("./", workerURL).href;
    var unregister = window.navigator.serviceWorker
      ? window.navigator.serviceWorker.getRegistrations().then(function (registrations) {
        return Promise.all(registrations.filter(function (registration) {
          return registration.scope === scope;
        }).map(function (registration) { return registration.unregister(); }));
      }) : Promise.resolve();
    var clearCaches = window.caches
      ? window.caches.keys().then(function (keys) {
        return Promise.all(keys.filter(function (key) { return key.indexOf("qurvynex-") === 0; }).map(function (key) {
          return window.caches.delete(key);
        }));
      }) : Promise.resolve();
    return Promise.allSettled([unregister, clearCaches]);
  }

  function recoveryPanel(strings) {
    var panel = document.createElement("main");
    panel.className = "container stack";
    panel.setAttribute("role", "alert");
    var heading = document.createElement("h1");
    heading.textContent = strings.heading || "";
    var message = document.createElement("p");
    message.textContent = strings.message || "";
    var link = document.createElement("a");
    link.className = "btn btn-primary";
    link.href = window.location.href;
    link.textContent = strings.reload || "";
    panel.append(heading, message, link);
    document.title = strings.title || "";
    document.documentElement.lang = strings.lang || "en";
    document.documentElement.dir = strings.dir || "ltr";
    document.body.replaceChildren(panel);
  }

  function recoveryStrings() {
    var element = document.getElementById("offline-strings");
    return element ? {
      lang: element.getAttribute("data-lang"),
      dir: element.getAttribute("data-dir"),
      title: element.getAttribute("data-title"),
      heading: element.getAttribute("data-heading"),
      message: element.getAttribute("data-message"),
      reload: element.getAttribute("data-reload")
    } : {};
  }

  var recoveryTimer = window.setTimeout(function () {
    var recoveredKey = "qurvynex_recovered";
    try {
      if (window.sessionStorage.getItem(recoveredKey)) {
        recoveryPanel(recoveryStrings());
        return;
      }
      window.sessionStorage.setItem(recoveredKey, "1");
    } catch (_) {
      recoveryPanel(recoveryStrings());
      return;
    }
    removeServiceWorkers().then(function () { window.location.reload(); });
  }, 10000);
  document.addEventListener("DOMContentLoaded", function () { window.clearTimeout(recoveryTimer); }, { once: true });

  function registerServiceWorker() {
    var installButton = document.querySelector("[data-install-action]");
    var updateBanner = null;
    var offlineIndicator = document.getElementById("offline-indicator");
    var installPrompt = null;
    var updateAccepted = false;
    var reloading = false;
    var required = serviceWorkerRequired();
    function reloadOnce() {
      if (reloading) return;
      reloading = true;
      window.location.reload();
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
    if (!("serviceWorker" in navigator)) return;
    if (!isInstalledApp() && !required) {
      removeServiceWorkers().catch(function () { return null; });
      return;
    }
    if (window.location.protocol !== "https:" && window.location.hostname !== "localhost" && window.location.hostname !== "127.0.0.1") return;
    cacheOfflineStrings();
    navigator.serviceWorker.addEventListener("controllerchange", function () {
      if (updateAccepted) reloadOnce();
    });
    window.addEventListener("load", function () {
      var workerURL = serviceWorkerURL();
      var scope = new URL("./", workerURL).href;
      navigator.serviceWorker.register(workerURL.href, { scope: scope }).then(function (registration) {
        registration.update().catch(function () { return null; });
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
        document.addEventListener("visibilitychange", function () {
          if (!document.hidden) registration.update().catch(function () { return null; });
        });
        window.addEventListener("online", function () {
          registration.update().catch(function () { return null; });
        });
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

  function showCopyFeedback(button, label) {
    var state = button._copyFeedbackState;
    if (!state) {
      var icon = button.querySelector(".copy-icon, [aria-hidden='true']");
      var feedbackIcon = document.createElement("span");
      feedbackIcon.className = "copy-icon";
      feedbackIcon.setAttribute("aria-hidden", "true");
      feedbackIcon.textContent = "✓";
      button.insertBefore(feedbackIcon, button.firstChild);
      var oldIconHidden = icon ? icon.hidden : false;
      if (icon) icon.hidden = true;

      var copyText = button.querySelector(".copy-text");
      var createdCopyText = false;
      var oldTextNode = null;
      var oldCopyText = "";
      if (!copyText) {
        oldTextNode = Array.prototype.find.call(button.childNodes, function (node) {
          return node.nodeType === Node.TEXT_NODE && node.textContent.trim() !== "";
        });
        copyText = document.createElement("span");
        copyText.className = "copy-text";
        if (oldTextNode) {
          oldCopyText = oldTextNode.textContent;
          copyText.textContent = oldCopyText;
          button.replaceChild(copyText, oldTextNode);
        } else {
          button.appendChild(copyText);
        }
        createdCopyText = true;
      } else {
        oldCopyText = copyText.textContent;
      }
      var oldAriaLive = copyText.getAttribute("aria-live");
      var oldButtonAriaLive = button.getAttribute("aria-live");
      if (createdCopyText) button.setAttribute("aria-live", "polite");
      state = {
        icon: icon,
        feedbackIcon: feedbackIcon,
        oldIconHidden: oldIconHidden,
        copyText: copyText,
        createdCopyText: createdCopyText,
        oldTextNode: oldTextNode,
        oldCopyText: oldCopyText,
        oldAriaLive: oldAriaLive,
        oldButtonAriaLive: oldButtonAriaLive
      };
      button._copyFeedbackState = state;
    } else if (button._copyFeedbackTimer) {
      window.clearTimeout(button._copyFeedbackTimer);
    }

    state.copyText.setAttribute("aria-live", "polite");
    state.copyText.textContent = label;
    button.classList.add("is-copied");
    button._copyFeedbackTimer = window.setTimeout(function () {
      button.classList.remove("is-copied");
      state.feedbackIcon.remove();
      if (state.icon) state.icon.hidden = state.oldIconHidden;
      if (state.createdCopyText) {
        if (state.oldTextNode) button.replaceChild(state.oldTextNode, state.copyText);
        else state.copyText.remove();
      } else {
        state.copyText.textContent = state.oldCopyText;
        if (state.oldAriaLive === null) state.copyText.removeAttribute("aria-live");
        else state.copyText.setAttribute("aria-live", state.oldAriaLive);
      }
      if (state.oldButtonAriaLive === null) button.removeAttribute("aria-live");
      else button.setAttribute("aria-live", state.oldButtonAriaLive);
      delete button._copyFeedbackState;
      delete button._copyFeedbackTimer;
    }, 2000);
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
    var dismissLabel = container.getAttribute("data-dismiss-label") || "";
    close.setAttribute("aria-label", dismissLabel);
    close.setAttribute("title", dismissLabel);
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
    if (item.removing) return;
    item.removing = true;
    var finishRemoval = function (event) {
      if (event && event.target !== item.element) return;
      if (item.removed) return;
      item.removed = true;
      window.clearTimeout(item.removalTimer);
      item.element.remove();
      activeToasts.delete(id);
      if (toastQueue.length > 0) renderToast(toastQueue.shift());
    };
    item.element.classList.add("toast-removing");
    item.element.addEventListener("animationend", finishRemoval, { once: true });
    item.removalTimer = window.setTimeout(finishRemoval, 250);
  }

  function dismissAllToasts() {
    activeToasts.forEach(function (item) {
      if (item.timer) window.clearTimeout(item.timer);
      if (item.removalTimer) window.clearTimeout(item.removalTimer);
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
        var target = nextTheme(next);
        form.elements.theme.value = target;
        var button = form.querySelector(".theme-button");
        var label = form.getAttribute("data-theme-label-" + target);
        if (button && label) {
          button.setAttribute("data-theme", next);
          button.setAttribute("aria-label", label);
          button.setAttribute("title", label);
          var hiddenLabel = button.querySelector(".visually-hidden");
          if (hiddenLabel) hiddenLabel.textContent = label;
        }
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

  function enhanceHealthAutoRefresh() {
    var page = document.querySelector("[data-health-auto-refresh]");
    var lastChecked = page && page.querySelector("[data-health-last-checked]");
    if (!page || !lastChecked) return;

    var remaining = 30;
    var paused = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var paragraph = document.createElement("p");
    paragraph.className = "auto-refresh";
    paragraph.appendChild(document.createTextNode((page.dataset.autoRefreshLabel || "") + " "));

    var countdown = document.createElement("span");
    countdown.id = "countdown";
    countdown.textContent = String(remaining);
    paragraph.appendChild(countdown);
    paragraph.appendChild(document.createTextNode("s "));

    var button = document.createElement("button");
    button.className = "btn btn-secondary btn-sm";
    button.type = "button";
    button.setAttribute("aria-pressed", String(paused));
    button.textContent = paused ? page.dataset.resumeLabel : page.dataset.pauseLabel;
    button.addEventListener("click", function () {
      paused = !paused;
      button.setAttribute("aria-pressed", String(paused));
      button.textContent = paused ? page.dataset.resumeLabel : page.dataset.pauseLabel;
    });
    paragraph.appendChild(button);
    lastChecked.parentNode.insertBefore(paragraph, lastChecked.nextSibling);

    function tick() {
      if (!paused) remaining -= 1;
      if (remaining <= 0) {
        window.location.reload();
        return;
      }
      countdown.textContent = String(remaining);
      window.setTimeout(tick, 1000);
    }
    window.setTimeout(tick, 1000);
  }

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
        showCopyFeedback(el, copied);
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
    enhanceHealthAutoRefresh();
    enhanceVisibleTokenCopy();
    document.querySelectorAll("[data-js-gallery-indeterminate]").forEach(function (input) {
      input.indeterminate = true;
    });
    document.querySelectorAll("[data-js-gallery-open-modal]").forEach(function (button) {
      button.addEventListener("click", function () {
        var dialog = button.parentElement.querySelector("[data-js-gallery-modal]");
        if (dialog && !dialog.open) dialog.showModal();
      });
    });
    document.querySelectorAll("[data-js-gallery-close-modal]").forEach(function (button) {
      button.addEventListener("click", function () {
        var dialog = button.closest("[data-js-gallery-modal]");
        if (dialog && dialog.open) dialog.close();
      });
    });
    document.querySelectorAll("[data-flash-kind]").forEach(function (flash) {
      var message = flash.textContent.trim();
      if (!message) return;
      showToast(message, flash.getAttribute("data-flash-kind"));
      flash.hidden = true;
    });
  });
})();
