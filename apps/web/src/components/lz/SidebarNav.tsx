"use client";

import { motion } from "motion/react";
import { PanelLeftClose, PanelLeftOpen } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useId } from "react";
import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { createStoredBoolean } from "@/lib/hooks";
import { NAV_GROUPS, isActivePath, type NavItem } from "@/lib/nav";
import { cn } from "@/lib/utils";
import { BrandMark, Wordmark } from "./brand";
import { EngineStatus } from "./EngineStatus";
import { SPRING, useReduced } from "./motion";
import { ThemeToggle } from "./ThemeToggle";

/** `[collapsed, setCollapsed]` for the desktop sidebar, persisted in localStorage (`lz.sidebar.collapsed`). */
export const useSidebarCollapsed = createStoredBoolean("lz.sidebar.collapsed", false);

interface SidebarNavProps {
  /** Icon rail presentation (76px) with tooltips. */
  collapsed?: boolean;
  /** Renders the collapse/expand button when provided. */
  onToggleCollapsed?: () => void;
  /** Called after a link is activated (the mobile drawer closes itself here). */
  onNavigate?: () => void;
  className?: string;
}

function NavLink({
  item,
  active,
  collapsed,
  layoutId,
  onNavigate,
}: {
  item: NavItem;
  active: boolean;
  collapsed: boolean;
  layoutId: string;
  onNavigate?: () => void;
}) {
  const reduce = useReduced();
  const Icon = item.icon;
  const link = (
    <Link
      href={item.href}
      aria-current={active ? "page" : undefined}
      onClick={onNavigate}
      className={cn(
        "group relative flex h-11 items-center gap-3 rounded-xl px-3 text-sm font-medium outline-offset-0 transition-colors focus-visible:outline-2",
        collapsed && "justify-center px-0",
        active ? "text-foreground" : "text-muted-foreground hover:bg-muted/70 hover:text-foreground",
      )}
    >
      {active ? (
        <motion.span
          layoutId={layoutId}
          aria-hidden
          className="absolute inset-0 rounded-xl bg-surface-2 ring-1 ring-border"
          transition={reduce ? { duration: 0 } : SPRING}
        />
      ) : null}
      <Icon className={cn("relative size-[18px] shrink-0 transition-colors", active && "text-primary-text")} aria-hidden />
      <span className={cn("relative truncate", collapsed && "sr-only")}>{item.label}</span>
      {active && !collapsed ? (
        <span aria-hidden className="relative ml-auto h-4 w-1 rounded-full bg-brand-gradient" />
      ) : null}
    </Link>
  );

  if (!collapsed) return link;
  return (
    <Tooltip>
      <TooltipTrigger asChild>{link}</TooltipTrigger>
      <TooltipContent side="right" sideOffset={8}>
        {item.label}
      </TooltipContent>
    </Tooltip>
  );
}

/**
 * Sidebar content: brand, 5 groups / 18 items, engine status and theme toggle.
 * Used by the fixed desktop sidebar and inside the mobile drawer.
 */
export function SidebarNav({ collapsed = false, onToggleCollapsed, onNavigate, className }: SidebarNavProps) {
  const pathname = usePathname();
  const layoutId = `nav-active-${useId()}`;

  return (
    <div className={cn("flex h-full flex-col", className)}>
      <div className={cn("flex items-center gap-2 py-4", collapsed ? "flex-col px-0" : "justify-between px-5")}>
        <Link
          href="/"
          onClick={onNavigate}
          aria-label="LatticeZero dashboard"
          className="flex items-center gap-2.5 rounded-xl outline-offset-4"
        >
          <BrandMark size={34} animate />
          {collapsed ? null : <Wordmark className="text-[1.2rem]" />}
        </Link>
        {onToggleCollapsed ? (
          <Tooltip>
            <TooltipTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                onClick={onToggleCollapsed}
                aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
                aria-expanded={!collapsed}
                className="size-11 text-muted-foreground"
              >
                {collapsed ? <PanelLeftOpen className="size-[18px]" /> : <PanelLeftClose className="size-[18px]" />}
              </Button>
            </TooltipTrigger>
            <TooltipContent side="right" sideOffset={8}>
              {collapsed ? "Expand sidebar" : "Collapse sidebar"}
            </TooltipContent>
          </Tooltip>
        ) : null}
      </div>

      <nav aria-label="Primary" className="scrollbar-thin min-h-0 flex-1 overflow-y-auto px-3 pb-4">
        {NAV_GROUPS.map((group, index) => (
          <div key={group.label} className={cn(index > 0 && (collapsed ? "mt-3 border-t pt-3" : "mt-5"))}>
            {collapsed ? null : (
              <p className="px-3 pb-1.5 text-xs font-medium text-muted-foreground">{group.label}</p>
            )}
            <ul aria-label={group.label} className="space-y-0.5">
              {group.items.map((item) => (
                <li key={item.href}>
                  <NavLink
                    item={item}
                    active={isActivePath(pathname, item.href)}
                    collapsed={collapsed}
                    layoutId={layoutId}
                    onNavigate={onNavigate}
                  />
                </li>
              ))}
            </ul>
          </div>
        ))}
      </nav>

      <div className={cn("space-y-1.5 border-t p-3", collapsed && "flex flex-col items-center")}>
        <EngineStatus compact={collapsed} />
        <ThemeToggle showLabel={!collapsed} className={cn(!collapsed && "w-full justify-start", collapsed && "size-11")} />
      </div>
    </div>
  );
}
