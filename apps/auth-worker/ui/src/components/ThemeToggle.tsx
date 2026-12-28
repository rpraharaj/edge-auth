import { Moon, Sun } from "lucide-react";
import { useEffect, useState } from "react";

const STORAGE_KEY = "edge-auth-color-scheme";

function getSystemScheme(): "light" | "dark" {
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function readStoredScheme(): "light" | "dark" | null {
  try {
    const val = localStorage.getItem(STORAGE_KEY);
    return val === "light" || val === "dark" ? val : null;
  } catch {
    return null;
  }
}

function applyMetaScheme(stored: "light" | "dark" | null): void {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute("content", stored ?? "light dark");
  }
}

/**
 * Accessible two-state color-scheme toggle following Modern Web Guidance:
 * toggles between System default and the opposite literal override,
 * removing the stored override when reverting to match the current OS preference.
 */
export function ThemeToggle() {
  const [stored, setStored] = useState<"light" | "dark" | null>(() => readStoredScheme());
  const [system, setSystem] = useState<"light" | "dark">(() => getSystemScheme());

  const resolved = stored ?? system;

  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onSystemChange = () => setSystem(mq.matches ? "dark" : "light");
    const onStorage = (e: StorageEvent) => {
      if (e.key === STORAGE_KEY) {
        const next = readStoredScheme();
        setStored(next);
        applyMetaScheme(next);
      }
    };
    mq.addEventListener("change", onSystemChange);
    window.addEventListener("storage", onStorage);
    return () => {
      mq.removeEventListener("change", onSystemChange);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  const handleToggle = () => {
    const target: "light" | "dark" = resolved === "dark" ? "light" : "dark";
    const currentSys = getSystemScheme();
    const nextStored = target === currentSys ? null : target;

    try {
      if (nextStored) {
        localStorage.setItem(STORAGE_KEY, nextStored);
      } else {
        localStorage.removeItem(STORAGE_KEY);
      }
    } catch {
      // Apply in-memory even if localStorage is blocked
    }

    setStored(nextStored);
    applyMetaScheme(nextStored);
  };

  return (
    <button
      type="button"
      onClick={handleToggle}
      aria-label={resolved === "dark" ? "Switch to light theme" : "Switch to dark theme"}
      title={resolved === "dark" ? "Switch to light theme" : "Switch to dark theme"}
      className="ea-btn-secondary h-10 w-10 !min-h-0 px-0"
    >
      {resolved === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
    </button>
  );
}
