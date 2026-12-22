"use strict";
const themeButton = document.querySelector(".theme-toggle");
function updateThemeButton() {
    const dark = document.documentElement.dataset.theme === "dark";
    themeButton.setAttribute("aria-pressed", String(dark));
    themeButton.setAttribute("aria-label", "Dark theme");
    themeButton.textContent = dark ? "Light theme" : "Dark theme";
}
themeButton.addEventListener("click", () => {
    const theme = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("threatlens-theme", theme); } catch (_) { /* Theme remains active for this page. */ }
    updateThemeButton();
});
updateThemeButton();
