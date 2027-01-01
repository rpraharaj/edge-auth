(() => {
  // Runs before first paint to apply a stored light/dark override
  let stored = null;
  try {
    stored = localStorage.getItem("edge-auth-color-scheme");
  } catch (_) {
    // Ignore storage access errors in restricted contexts
  }
  if (stored === "light" || stored === "dark") {
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute("content", stored);
  }
})();
