// 🌗 Tema kontrolü
const themeToggle = document.getElementById("themeToggle");
const themeIcon = document.getElementById("themeIcon");

function applyTheme(theme) {
    document.body.classList.remove("theme-light", "theme-dark");
    document.body.classList.add(theme === "dark" ? "theme-dark" : "theme-light");
    if (themeIcon) themeIcon.className = theme === "dark" ? "bi bi-moon-fill" : "bi bi-sun-fill";

    // Navbar ve footer teması da dinamik olsun
    const navbar = document.querySelector(".navbar");
    const footer = document.querySelector("footer");
    if (theme === "dark") {
        if (navbar) navbar.classList.add("navbar-dark", "bg-dark");
        if (footer) footer.classList.add("bg-dark", "text-light");
    } else {
        if (navbar) navbar.classList.remove("navbar-dark", "bg-dark");
        if (footer) footer.classList.remove("bg-dark", "text-light");
    }
}

// İlk yükleme → kullanıcı teması
fetch("/api/Theme/GetTheme").then(r => r.json()).then(d => {
    const currentTheme = d.theme || localStorage.getItem("theme") || "light";
    localStorage.setItem("theme", currentTheme);
    applyTheme(currentTheme);
});

// Tema butonuna tıklandığında
if (themeToggle) {
    themeToggle.addEventListener("click", () => {
        const t = localStorage.getItem("theme") === "light" ? "dark" : "light";
        localStorage.setItem("theme", t);
        applyTheme(t);

        fetch("/api/Theme/SetTheme", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ theme: t })
        });
    });
}

// 🌍 Dil – ilk yüklemede dropdown güncelle
fetch("/Locale/Get").then(r => r.json()).then(d => {
    const current = d.locale || "tr-TR";
    const item = document.querySelector(`[data-locale='${current}']`);
    if (item) document.getElementById("currentLocaleText").textContent = item.textContent;
});

// 🌍 Dil seçimi
document.querySelectorAll(".locale-option").forEach(opt => {
    opt.addEventListener("click", () => {
        const selected = opt.getAttribute("data-locale");
        fetch("/Locale/Set", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({ culture: selected })
        }).then(() => location.reload()); // Cookie yazıldıktan sonra reload
    });
});

// ⚙️ Eklenti 1: Footer çakışmalarını önle
window.addEventListener("load", () => {
    const footer = document.querySelector("footer");
    if (footer) {
        footer.style.pointerEvents = "none";
        footer.style.zIndex = "1";
    }

    document.querySelectorAll("button, .btn, form, .card").forEach(el => {
        el.style.position = "relative";
        el.style.zIndex = "1000";
    });
});

// ⚙️ Eklenti 2: Debug modu (tıklanma testi)
document.querySelectorAll("button, a.btn").forEach(el => {
    el.addEventListener("click", () => {
        console.log("Tıklandı:", el.innerText.trim());
    });
});

// ==== Scroll: navbar'a blur + shadow ====
(function () {
    const nav = document.querySelector('.navbar');
    if (!nav) return;
  
    const apply = () => {
      if (window.scrollY > 4) {
        nav.classList.add('nav-scrolled');
      } else {
        nav.classList.remove('nav-scrolled');
      }
    };
  
    // İlk yükleme + scroll’da uygula
    window.addEventListener('scroll', apply, { passive: true });
    window.addEventListener('load', apply);
    apply();
  })();
