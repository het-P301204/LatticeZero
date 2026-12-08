"use client";

import { AnimatePresence, motion } from "motion/react";
import { Moon, Sun } from "lucide-react";
import { useTheme } from "next-themes";
import { Button } from "@/components/ui/button";
import { useMounted } from "@/lib/hooks";
import { cn } from "@/lib/utils";
import { EASE, useReduced } from "./motion";

interface ThemeToggleProps {
  className?: string;
  /** Show the current action as text next to the icon. */
  showLabel?: boolean;
}

/** Switches between the dark (default) and light themes. */
export function ThemeToggle({ className, showLabel = false }: ThemeToggleProps) {
  const { resolvedTheme, setTheme } = useTheme();
  const mounted = useMounted();
  const reduce = useReduced();
  const isDark = !mounted || resolvedTheme !== "light";
  const next = isDark ? "light" : "dark";
  const label = `Switch to ${next} theme`;

  return (
    <Button
      type="button"
      variant="ghost"
      size={showLabel ? "default" : "icon"}
      aria-label={label}
      title={label}
      onClick={() => setTheme(next)}
      className={cn("text-muted-foreground hover:text-foreground", className)}
    >
      <span className="relative grid size-4 place-items-center">
        <AnimatePresence mode="wait" initial={false}>
          <motion.span
            key={isDark ? "moon" : "sun"}
            className="absolute inset-0 grid place-items-center"
            initial={reduce ? false : { opacity: 0, rotate: -50, scale: 0.7 }}
            animate={{ opacity: 1, rotate: 0, scale: 1 }}
            exit={reduce ? { opacity: 0 } : { opacity: 0, rotate: 50, scale: 0.7 }}
            transition={{ duration: 0.18, ease: EASE }}
          >
            {isDark ? <Moon className="size-4" /> : <Sun className="size-4" />}
          </motion.span>
        </AnimatePresence>
      </span>
      {showLabel ? <span>{isDark ? "Dark theme" : "Light theme"}</span> : null}
    </Button>
  );
}
