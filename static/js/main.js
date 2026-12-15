/**
 * HelpHub – Lightweight Vanilla JS Interactions
 * Handles mobile menu, animated stat counters, delete confirmation modal,
 * live request search filtering, progress bars, toast dismissal, loading spinner,
 * and Email / Aadhaar login switcher.
 */

document.addEventListener("DOMContentLoaded", () => {
  // 1. Mobile navigation drawer
  const mobileToggle = document.getElementById("mobile-toggle");
  const navMenu = document.getElementById("nav-menu");
  if (mobileToggle && navMenu) {
    mobileToggle.addEventListener("click", () => {
      const isOpen = navMenu.classList.toggle("open");
      mobileToggle.setAttribute("aria-expanded", String(isOpen));
    });
  }

  // 2. Scroll reveal animations
  const revealEls = document.querySelectorAll(".reveal");
  if ("IntersectionObserver" in window) {
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            entry.target.classList.add("visible");
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.08 }
    );
    revealEls.forEach((el) => observer.observe(el));
  } else {
    revealEls.forEach((el) => el.classList.add("visible"));
  }

  // 3. Animated numeric stat counters
  document.querySelectorAll("[data-count]").forEach((el) => {
    const target = parseInt(el.getAttribute("data-count") || "0", 10);
    if (Number.isNaN(target) || target <= 0) {
      el.textContent = "0";
      return;
    }
    const duration = 700;
    const start = performance.now();
    const step = (now) => {
      const progress = Math.min((now - start) / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3);
      el.textContent = String(Math.round(target * eased));
      if (progress < 1) {
        requestAnimationFrame(step);
      } else {
        el.textContent = String(target);
      }
    };
    requestAnimationFrame(step);
  });

  // 4. Animate progress bars on load
  document.querySelectorAll(".progress-fill[data-width]").forEach((bar) => {
    const width = bar.getAttribute("data-width") || "0%";
    requestAnimationFrame(() => {
      bar.style.width = width;
    });
  });

  // 5. Auto-dismiss toast notifications
  document.querySelectorAll(".toast").forEach((toast) => {
    const closeBtn = toast.querySelector(".toast-close");
    if (closeBtn) {
      closeBtn.addEventListener("click", () => toast.remove());
    }
    setTimeout(() => {
      toast.style.opacity = "0";
      toast.style.transform = "translateX(20px)";
      toast.style.transition = "all 250ms ease";
      setTimeout(() => toast.remove(), 260);
    }, 5200);
  });

  // 6. Password visibility toggles
  document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = targetId ? document.getElementById(targetId) : null;
      if (!input) return;
      input.type = input.type === "password" ? "text" : "password";
    });
  });

  // 7. Confirmation modal for delete actions
  const modal = document.getElementById("confirm-modal");
  const modalTitle = document.getElementById("modal-title");
  const modalBody = document.getElementById("modal-body");
  const modalConfirm = document.getElementById("modal-confirm");
  const modalCancel = document.getElementById("modal-cancel");
  let pendingForm = null;

  document.querySelectorAll("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (e) => {
      if (form.dataset.confirmed === "true") return;
      e.preventDefault();
      pendingForm = form;
      if (modalTitle) {
        modalTitle.textContent = form.getAttribute("data-confirm-title") || "Confirm Action";
      }
      if (modalBody) {
        modalBody.textContent =
          form.getAttribute("data-confirm") || "Are you sure you want to continue?";
      }
      if (modal) {
        modal.classList.add("open");
      }
    });
  });

  if (modalCancel && modal) {
    modalCancel.addEventListener("click", () => {
      modal.classList.remove("open");
      pendingForm = null;
    });
    modal.addEventListener("click", (e) => {
      if (e.target === modal) {
        modal.classList.remove("open");
        pendingForm = null;
      }
    });
  }

  if (modalConfirm && modal) {
    modalConfirm.addEventListener("click", () => {
      if (!pendingForm) return;
      pendingForm.dataset.confirmed = "true";
      modal.classList.remove("open");
      showLoading();
      pendingForm.submit();
    });
  }

  // 8. Show subtle loading spinner on form submits
  const loadingOverlay = document.getElementById("loading-overlay");
  function showLoading() {
    if (loadingOverlay) {
      loadingOverlay.classList.add("active");
    }
  }

  document.querySelectorAll("form[data-loading]").forEach((form) => {
    form.addEventListener("submit", () => {
      if (form.hasAttribute("data-confirm") && form.dataset.confirmed !== "true") {
        return;
      }
      showLoading();
    });
  });

  // 9. Instant client-side search filter for request cards
  const liveSearchInput = document.querySelector("[data-live-search]");
  if (liveSearchInput) {
    liveSearchInput.addEventListener("input", () => {
      const term = liveSearchInput.value.trim().toLowerCase();
      const cards = document.querySelectorAll("[data-request-card]");
      cards.forEach((card) => {
        const text = (card.getAttribute("data-search-text") || "").toLowerCase();
        card.style.display = !term || text.includes(term) ? "" : "none";
      });
    });
  }

  // 10. Login method switcher (Email vs Aadhaar + Password vs Aadhaar + OTP)
  const loginMethodInput = document.getElementById("login-method");
  const identifierInput = document.getElementById("identifier");
  const identifierLabel = document.getElementById("identifier-label");
  const identifierHint = document.getElementById("identifier-hint");
  const passwordPanel = document.getElementById("password-login-panel");
  const otpPanel = document.getElementById("otp-login-panel");
  const authTabs = document.querySelectorAll("[data-login-tab]");

  if (authTabs.length && passwordPanel && otpPanel) {
    const setLoginMethod = (method, clearInput = false) => {
      authTabs.forEach((tab) => {
        const active = tab.getAttribute("data-login-tab") === method;
        tab.classList.toggle("active", active);
        tab.setAttribute("aria-selected", String(active));
      });

      if (method === "otp") {
        passwordPanel.style.display = "none";
        otpPanel.style.display = "block";
        return;
      }

      otpPanel.style.display = "none";
      passwordPanel.style.display = "block";
      if (loginMethodInput) loginMethodInput.value = method;

      if (identifierInput && identifierLabel) {
        if (method === "aadhaar") {
          identifierLabel.textContent = "Aadhaar Number (12 Digits)";
          identifierInput.type = "text";
          identifierInput.placeholder = "e.g. 1111 2222 3333";
          identifierInput.setAttribute("inputmode", "numeric");
          identifierInput.setAttribute("maxlength", "14");
          identifierInput.setAttribute("autocomplete", "off");
          if (identifierHint) identifierHint.style.display = "block";
        } else {
          identifierLabel.textContent = "Email Address";
          identifierInput.type = "email";
          identifierInput.placeholder = "you@example.com";
          identifierInput.setAttribute("inputmode", "email");
          identifierInput.removeAttribute("maxlength");
          identifierInput.setAttribute("autocomplete", "email");
          if (identifierHint) identifierHint.style.display = "none";
        }
        if (clearInput) {
          identifierInput.value = "";
          identifierInput.focus();
        }
      }
    };

    authTabs.forEach((tab) => {
      tab.addEventListener("click", () => {
        setLoginMethod(tab.getAttribute("data-login-tab") || "email", true);
      });
    });

    const initialMethod = otpPanel.getAttribute("data-initial-method") || "email";
    setLoginMethod(initialMethod, false);
  }
});
