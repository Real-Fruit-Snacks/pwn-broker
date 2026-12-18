// Pwn handbook. The five projects share one theme preference and menu.
(() => {
    "use strict";
    const root = document.documentElement;
    const toggle = document.querySelector(".pwn-mode");
    const reduced = matchMedia("(prefers-reduced-motion: reduce)");
    function setTheme(value) {
        const light = value === "light" || value === "dayshift";
        const theme = light ? "light" : "dark";
        root.dataset.theme = theme;
        document.querySelector('meta[name="color-scheme"]').content = theme;
        document.querySelector('meta[name="theme-color"]').content = light ? "#F5F7F9" : "#050507";
        toggle.setAttribute("aria-pressed", String(light));
        toggle.title = light ? "Switch to dark mode" : "Switch to light mode";
    }
    function restoreTheme() {
        try {
            setTheme(localStorage.getItem("rfs-theme") || localStorage.getItem("color-scheme"));
        } catch {
            setTheme(root.dataset.theme);
        }
    }
    restoreTheme();
    toggle.hidden = false;
    addEventListener("storage", event => {
        if (event.key === null || event.key === "rfs-theme" || event.key === "color-scheme") restoreTheme();
    });
    addEventListener("pageshow", event => { if (event.persisted) restoreTheme(); });
    toggle.addEventListener("click", () => {
        const change = () => {
            setTheme(root.dataset.theme === "light" ? "dark" : "light");
            try {
                localStorage.setItem("rfs-theme", root.dataset.theme);
                localStorage.setItem("color-scheme", root.dataset.theme);
            } catch { /* The page also works with storage blocked. */ }
        };
        if (reduced.matches || !document.startViewTransition) return change();
        const bounds = toggle.getBoundingClientRect();
        const x = bounds.left + bounds.width / 2, y = bounds.top + bounds.height / 2;
        const radius = Math.ceil(Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y))) + 1;
        const transition = document.startViewTransition(change);
        const reveal = transition.ready.then(() => root.animate(
            { clipPath: ["circle(0px at " + x + "px " + y + "px)", "circle(" + radius + "px at " + x + "px " + y + "px)"] },
            { duration: 520, easing: "cubic-bezier(.22,.61,.36,1)", pseudoElement: "::view-transition-new(root)" }
        ));
        Promise.allSettled([reveal, transition.updateCallbackDone, transition.finished]);
    });
    const menu = document.querySelector(".pwn-menu");
    if (!menu) return;
    const links = document.getElementById(menu.getAttribute("aria-controls"));
    menu.hidden = false;
    const close = () => menu.setAttribute("aria-expanded", "false");
    menu.addEventListener("click", () => {
        menu.setAttribute("aria-expanded", String(menu.getAttribute("aria-expanded") !== "true"));
    });
    links.addEventListener("click", close);
    matchMedia("(max-width: 49em)").addEventListener("change", close);
    document.addEventListener("keydown", event => {
        if (event.key === "Escape" && menu.getAttribute("aria-expanded") === "true") {
            close();
            menu.focus();
        }
    });
    for (const type of ["click", "focusin"]) {
        document.addEventListener(type, event => {
            if (!links.contains(event.target) && !menu.contains(event.target)) close();
        });
    }
})();

var Handbook = (function () {
    var still = matchMedia('(prefers-reduced-motion: reduce)');
    var $$ = function (sel, el) { return [].slice.call((el || document).querySelectorAll(sel)); };
    var toastEl = document.getElementById('rfs-toast');
    var toastTimer = null;

    function showToast(msg, kind) {
        if (!toastEl) return;
        var tag = kind === 'fail' ? '[x]' : '[ok]';
        toastEl.className = 'rfs-toast ' + (kind === 'fail' ? 'is-fail' : 'is-ok');
        toastEl.innerHTML = '<span class="k">' + tag + '</span> ' + msg;
        clearTimeout(toastTimer);
        try {
            if (typeof toastEl.showPopover === 'function') {
                if (toastEl.matches(':popover-open')) toastEl.hidePopover();
                toastEl.showPopover();
            } else {
                toastEl.hidden = false;
            }
        } catch (e) { toastEl.hidden = false; }
        if (typeof navigator.ariaNotify === 'function') {
            try { navigator.ariaNotify(tag + ' ' + msg, { priority: 'normal' }); } catch (e) {}
        }
        toastTimer = setTimeout(function () {
            try {
                if (typeof toastEl.hidePopover === 'function' && toastEl.matches(':popover-open')) toastEl.hidePopover();
                else toastEl.hidden = true;
            } catch (e) { toastEl.hidden = true; }
        }, 2400);
    }

    // ---- copy ----
    $$('[data-copy]').forEach(function (b) {
        var label = b.textContent;
        b.addEventListener('click', function () {
            var done = function (ok) {
                b.textContent = ok ? '[ok] Copied' : 'Select it';
                if (ok) showToast('Command copied to clipboard.', 'ok');
                clearTimeout(b._t);
                b._t = setTimeout(function () { b.textContent = label; }, 1600);
            };
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(b.dataset.copy).then(function () { done(true); }, function () { done(false); });
            } else {
                done(false);
            }
        });
    });

    // ---- the checklist ----
    function checklist(list) {
        var items = $$('li[data-step]', list);
        return {
            open: function () {
                items.forEach(function (li) { li.dataset.state = 'open'; });
                if (items[0]) items[0].dataset.state = 'live';
            },
            tick: function (step) {
                var i = items.findIndex(function (li) { return li.dataset.step === String(step); });
                if (i < 0) return;
                items.slice(0, i + 1).forEach(function (li) { li.dataset.state = 'done'; });
                if (items[i + 1]) items[i + 1].dataset.state = 'live';
            },
            done: function () { items.forEach(function (li) { li.dataset.state = 'done'; }); }
        };
    }

    function whenSeen(el, reset, play) {
        var io;
        if ('IntersectionObserver' in window) {
            io = new IntersectionObserver(function (es) {
                es.forEach(function (e) { if (e.isIntersecting) { io.disconnect(); play(300); } });
            }, { threshold: 0.25 });
            io.observe(el);
        } else {
            play(300);
        }
        $$('[data-replay="' + el.id + '"]').forEach(function (b) {
            b.hidden = false;
            b.addEventListener('click', function () { if (io) io.disconnect(); reset(); play(0); });
        });
    }

    function terminal(screen, list) {
        if (!screen || still.matches) return;
        var ck = list ? checklist(list) : null;
        var code = screen.querySelector('code');
        [].slice.call(code.childNodes).forEach(function (n) {
            if (n.nodeType !== 3 || !/^\n+$/.test(n.data)) return;
            var prev = n.previousSibling, count = n.data.length;
            if (prev && prev.classList && prev.classList.contains('ln')) { prev.appendChild(document.createTextNode('\n')); count--; }
            for (var k = 0; k < count; k++) { var b = document.createElement('span'); b.className = 'ln blank'; b.textContent = '\n'; code.insertBefore(b, n); }
            n.remove();
        });
        var rate = 45, lines = $$('.ln:not(.end)', screen), end = screen.querySelector('.ln.end');
        var cursor = screen.querySelector('.cursor');
        lines.forEach(function (ln) {
            var t = ln.querySelector('.t');
            if (t) { ln._text = t.textContent; ln._rest = document.createElement('span'); ln._rest.className = 'rest'; }
        });
        function hide() {
            clearTimeout(screen._t);
            cursor.classList.remove('blink');
            lines.forEach(function (ln) {
                var t = ln.querySelector('.t');
                if (t) { t.textContent = ''; ln._rest.textContent = ln._text; }
                ln.classList.add('wait');
            });
            end.classList.add('wait');
            if (ck) ck.open();
        }
        function play(delay) {
            var i = 0;
            hide();
            function shown(ln) { if (ck && ln.dataset.step) ck.tick(ln.dataset.step); }
            function step() {
                if (i >= lines.length) {
                    end.appendChild(cursor); end.classList.remove('wait');
                    void cursor.offsetWidth; cursor.classList.add('blink');
                    if (ck) ck.done();
                    return;
                }
                var ln = lines[i++], t = ln.querySelector('.t'), n = 0;
                ln.classList.remove('wait');
                if (!t) { shown(ln); screen._t = setTimeout(step, ln.classList.contains('blank') ? 0 : 120); return; }
                t.after(cursor); cursor.after(ln._rest);
                (function tick() {
                    t.textContent = ln._text.slice(0, n); ln._rest.textContent = ln._text.slice(n);
                    if (n++ < ln._text.length) { screen._t = setTimeout(tick, rate); } else { shown(ln); screen._t = setTimeout(step, 250); }
                })();
            }
            screen._t = setTimeout(step, delay);
        }
        hide();
        screen.classList.add('live');
        whenSeen(screen, hide, play);
    }

    return { still: still, $$: $$, checklist: checklist, whenSeen: whenSeen, terminal: terminal, toast: showToast };
})();

// ---------- this page: pwn-broker ----------
Handbook.terminal(document.getElementById('screen'), document.getElementById('box-ck'));
