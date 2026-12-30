(() => {
  const root = document.documentElement;
  const preference = "assetwatch-theme";

  try {
    if (localStorage.getItem(preference) === "light") {
      root.dataset.theme = "light";
    }
  } catch {
    // The theme can still be changed for the current page.
  }

  document.addEventListener("DOMContentLoaded", () => {
    const button = document.querySelector("[data-theme-toggle]");
    if (!button) return;

    const meta = document.querySelector('meta[name="theme-color"]');
    const render = () => {
      button.setAttribute("aria-pressed", String(root.dataset.theme === "light"));
      meta.content = getComputedStyle(root).getPropertyValue("--bg").trim();
    };

    render();
    button.hidden = false;
    button.addEventListener("click", () => {
      const theme = root.dataset.theme === "light" ? "dark" : "light";
      root.dataset.theme = theme;
      try {
        localStorage.setItem(preference, theme);
      } catch {
        // Storage is optional for the toggle.
      }
      render();
    });
  });
})();
