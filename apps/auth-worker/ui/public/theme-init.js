(function () {
  try {
    var stored = localStorage.getItem("edge-auth-color-scheme");
    if (stored === "light" || stored === "dark") {
      var meta = document.querySelector('meta[name="color-scheme"]');
      if (meta) meta.setAttribute("content", stored);
    }
  } catch (_) {
    // Ignore storage access errors in restricted contexts
  }
})();
