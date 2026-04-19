(function initAuthUI() {
    const config = window.AUTH_CONFIG || {};

    const toggle = document.getElementById("auth-toggle");
    const title = document.getElementById("auth-title");
    const subtitle = document.getElementById("auth-subtitle");
    const feedback = document.getElementById("auth-feedback");
    const googleLink = document.getElementById("google-auth-link");

    const loginForm = document.getElementById("login-form");
    const signupForm = document.getElementById("signup-form");
    const authCard = document.querySelector(".auth-card");
    const aiSwarm = document.getElementById("ai-swarm");
    const cursorBot = document.getElementById("cursor-bot");

    let mode = config.initialMode === "signup" ? "signup" : "login";

    setMode(mode);
    hydrateFlashMessage();
    bindToggleEvents();
    bindForm(loginForm, "login");
    bindForm(signupForm, "signup");
    initAmbientFx();

    function initAmbientFx() {
        const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
        if (reduceMotion) {
            return;
        }

        spawnAIDrones();
        bindPointerFx();
        bindResizeFx();
    }

    function spawnAIDrones() {
        if (!aiSwarm) {
            return;
        }

        aiSwarm.innerHTML = "";

        const count = Math.min(18, Math.max(10, Math.round(window.innerWidth / 120)));
        const fragment = document.createDocumentFragment();

        for (let index = 0; index < count; index += 1) {
            const node = document.createElement("div");
            node.className = "ai-drone";
            node.style.setProperty("--x", (Math.random() * 100).toFixed(2));
            node.style.setProperty("--y", (Math.random() * 84 + 8).toFixed(2));
            node.style.setProperty("--size", (20 + Math.random() * 24).toFixed(2));
            node.style.setProperty("--duration", `${(7 + Math.random() * 10).toFixed(2)}s`);
            node.style.setProperty("--delay", `${(-Math.random() * 9).toFixed(2)}s`);
            node.style.setProperty("--drift-x", `${Math.round(Math.random() * 130 - 65)}px`);
            node.style.setProperty("--drift-y", `${Math.round(Math.random() * -95 - 18)}px`);
            node.style.setProperty("--hue", `${Math.round(182 + Math.random() * 70)}`);
            node.style.setProperty("--pulse-speed", `${Math.round(820 + Math.random() * 900)}ms`);
            node.style.setProperty("--blink-speed", `${Math.round(680 + Math.random() * 700)}ms`);
            fragment.appendChild(node);
        }

        aiSwarm.appendChild(fragment);
    }

    function bindPointerFx() {
        if (!authCard) {
            return;
        }

        const hasFinePointer = window.matchMedia("(pointer: fine)").matches;
        if (!hasFinePointer) {
            if (cursorBot) {
                cursorBot.style.display = "none";
            }
            return;
        }

        let targetX = window.innerWidth / 2;
        let targetY = window.innerHeight / 2;
        let smoothX = targetX;
        let smoothY = targetY;

        const animate = () => {
            smoothX += (targetX - smoothX) * 0.12;
            smoothY += (targetY - smoothY) * 0.12;

            const normX = clamp((smoothX - window.innerWidth / 2) / (window.innerWidth / 2), -1, 1);
            const normY = clamp((smoothY - window.innerHeight / 2) / (window.innerHeight / 2), -1, 1);
            const tiltX = clamp(-normY * 6, -6, 6);
            const tiltY = clamp(normX * 8, -8, 8);
            const floatY = Math.sin(performance.now() / 940) * -4;

            authCard.style.transform = `translate3d(0, ${floatY.toFixed(2)}px, 0) rotateX(${tiltX.toFixed(2)}deg) rotateY(${tiltY.toFixed(2)}deg)`;

            if (cursorBot) {
                cursorBot.style.transform = `translate3d(${(smoothX - 18).toFixed(2)}px, ${(smoothY - 13).toFixed(2)}px, 0) rotate(${(tiltY * 2.2).toFixed(2)}deg)`;
            }

            window.requestAnimationFrame(animate);
        };

        window.addEventListener(
            "pointermove",
            (event) => {
                targetX = event.clientX;
                targetY = event.clientY;
                if (cursorBot) {
                    cursorBot.style.opacity = "1";
                }
            },
            { passive: true }
        );

        window.addEventListener("pointerleave", () => {
            if (cursorBot) {
                cursorBot.style.opacity = "0";
            }
        });

        window.addEventListener("blur", () => {
            if (cursorBot) {
                cursorBot.style.opacity = "0";
            }
        });

        animate();
    }

    function bindResizeFx() {
        let timeoutId = 0;
        window.addEventListener("resize", () => {
            window.clearTimeout(timeoutId);
            timeoutId = window.setTimeout(() => {
                spawnAIDrones();
            }, 160);
        });
    }

    function clamp(value, min, max) {
        return Math.min(max, Math.max(min, value));
    }

    function bindToggleEvents() {
        toggle.querySelectorAll(".toggle-btn").forEach((btn) => {
            btn.addEventListener("click", () => {
                const nextMode = btn.dataset.mode === "signup" ? "signup" : "login";
                if (nextMode !== mode) {
                    setMode(nextMode);
                    clearFeedback();
                }
            });
        });
    }

    function setMode(nextMode) {
        mode = nextMode;
        document.body.dataset.mode = mode;
        toggle.dataset.mode = mode;

        toggle.querySelectorAll(".toggle-btn").forEach((btn) => {
            const active = btn.dataset.mode === mode;
            btn.setAttribute("aria-selected", active ? "true" : "false");
        });

        const isLogin = mode === "login";
        loginForm.classList.toggle("hidden", !isLogin);
        signupForm.classList.toggle("hidden", isLogin);

        title.textContent = isLogin ? "Welcome Back" : "Create Your Account";
        subtitle.textContent = isLogin
            ? "Use your email and password to continue."
            : "Create your account to start using VINA.";

        googleLink.href = isLogin ? config.googleLoginUrl : config.googleSignupUrl;
        googleLink.textContent = isLogin ? "Continue with Google" : "Signup with Google";
    }

    function bindForm(form, formMode) {
        form.addEventListener("submit", async (event) => {
            event.preventDefault();

            if (formMode === "signup") {
                const password = (form.querySelector('input[name=\"password\"]') || {}).value || "";
                const confirm = (form.querySelector('input[name=\"confirm_password\"]') || {}).value || "";
                if (password !== confirm) {
                    showFeedback("Passwords do not match.", "error");
                    return;
                }
            }

            const button = form.querySelector(".primary-btn");
            const btnText = button.querySelector(".btn-text");
            const defaultText = btnText.textContent;

            button.disabled = true;
            btnText.textContent = "Please wait...";
            showFeedback("Processing request...", "info");

            try {
                const response = await fetch(form.action, {
                    method: "POST",
                    headers: {
                        "X-Requested-With": "XMLHttpRequest",
                        Accept: "application/json",
                    },
                    credentials: "same-origin",
                    body: new FormData(form),
                });

                const payload = await safeJson(response);
                const message = payload?.message || "Something went wrong. Please try again.";

                if (response.ok && payload?.success) {
                    showFeedback(message, "success");
                    window.setTimeout(() => {
                        window.location.assign(payload?.redirect_url || config.homeUrl || "/");
                    }, 550);
                    return;
                }

                showFeedback(message, "error");
                if (payload?.redirect_url) {
                    window.setTimeout(() => {
                        window.location.assign(payload.redirect_url);
                    }, 1200);
                }
            } catch (_error) {
                showFeedback("Network error. Please try again.", "error");
            } finally {
                button.disabled = false;
                btnText.textContent = defaultText;
            }
        });
    }

    async function safeJson(response) {
        try {
            return await response.json();
        } catch (_error) {
            return null;
        }
    }

    function hydrateFlashMessage() {
        const flashNode = document.getElementById("flash-data");
        if (!flashNode) {
            return;
        }

        try {
            const entries = JSON.parse(flashNode.textContent || "[]");
            if (!Array.isArray(entries) || entries.length === 0) {
                return;
            }

            const [category, message] = entries[entries.length - 1];
            const type = category === "success" ? "success" : category === "danger" ? "error" : "info";
            showFeedback(message, type);
        } catch (_error) {
            // Ignore malformed flash payloads.
        }
    }

    function showFeedback(message, type) {
        feedback.textContent = message;
        feedback.classList.toggle("is-error", type === "error");
        feedback.classList.toggle("is-success", type === "success");
    }

    function clearFeedback() {
        feedback.textContent = "";
        feedback.classList.remove("is-error", "is-success");
    }
})();
