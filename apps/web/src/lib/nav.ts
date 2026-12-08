import {
  Atom,
  BookOpenText,
  Compass,
  FileLock2,
  FileText,
  Gauge,
  History,
  Info,
  KeyRound,
  LayoutDashboard,
  LibraryBig,
  Network,
  PenLine,
  Radar,
  Route,
  Settings2,
  Sparkles,
  Timer,
  type LucideIcon,
} from "lucide-react";

export interface NavItem {
  label: string;
  href: string;
  icon: LucideIcon;
  /** Extra words matched by the command menu. */
  keywords?: string[];
}

export interface NavGroup {
  label: string;
  items: NavItem[];
}

/** Single source of truth for navigation (docs/DESIGN.md §6). */
export const NAV_GROUPS: NavGroup[] = [
  {
    label: "Overview",
    items: [
      { label: "Dashboard", href: "/", icon: LayoutDashboard, keywords: ["home", "overview"] },
      { label: "Getting started", href: "/getting-started", icon: Compass, keywords: ["guide", "tour", "begin"] },
    ],
  },
  {
    label: "Cryptographic lab",
    items: [
      { label: "PQC encryption", href: "/lab/encryption", icon: KeyRound, keywords: ["ml-kem", "message", "kem"] },
      { label: "File encryption", href: "/lab/files", icon: FileLock2, keywords: ["lzero", "upload", "encrypt file"] },
      { label: "Digital signatures", href: "/lab/signatures", icon: PenLine, keywords: ["ml-dsa", "slh-dsa", "sign", "verify"] },
      { label: "Hybrid TLS lab", href: "/lab/tls", icon: Network, keywords: ["handshake", "x25519mlkem768", "key exchange"] },
      { label: "Interactive playground", href: "/lab/playground", icon: Sparkles, keywords: ["alice", "bob", "demo"] },
    ],
  },
  {
    label: "Security assessment",
    items: [
      { label: "Website scanner", href: "/assess/scanner", icon: Radar, keywords: ["scan", "tls", "domain"] },
      { label: "Quantum readiness", href: "/assess/readiness", icon: Gauge, keywords: ["score", "assessment"] },
      { label: "Migration roadmap", href: "/assess/roadmap", icon: Route, keywords: ["plan", "migrate", "recommendations"] },
      { label: "Scan history", href: "/assess/history", icon: History, keywords: ["previous", "scans"] },
    ],
  },
  {
    label: "Research",
    items: [
      { label: "Algorithm explorer", href: "/research/algorithms", icon: BookOpenText, keywords: ["fips", "ml-kem", "ml-dsa", "reference"] },
      { label: "Benchmarking", href: "/research/benchmarks", icon: Timer, keywords: ["performance", "speed", "timing"] },
      { label: "Quantum threat simulator", href: "/research/threats", icon: Atom, keywords: ["shor", "grover", "harvest"] },
    ],
  },
  {
    label: "Resources",
    items: [
      { label: "Reports", href: "/reports", icon: FileText, keywords: ["pdf", "export"] },
      { label: "Documentation", href: "/docs", icon: LibraryBig, keywords: ["docs", "help", "api"] },
      { label: "Settings", href: "/settings", icon: Settings2, keywords: ["preferences", "retention"] },
      { label: "About LatticeZero", href: "/about", icon: Info, keywords: ["version", "license"] },
    ],
  },
];

export const NAV_ITEMS: NavItem[] = NAV_GROUPS.flatMap((g) => g.items);

/** Extra pages that exist but are not in the sidebar (dynamic routes). */
const EXTRA_CRUMBS: { prefix: string; parent: string; label: string }[] = [
  { prefix: "/assess/scans/", parent: "/assess/scanner", label: "Scan result" },
  { prefix: "/research/algorithms/", parent: "/research/algorithms", label: "Algorithm" },
];

export function isActivePath(pathname: string, href: string): boolean {
  if (href === "/") return pathname === "/";
  return pathname === href || pathname.startsWith(`${href}/`);
}

export function findNavItem(pathname: string): NavItem | undefined {
  return NAV_ITEMS.filter((i) => isActivePath(pathname, i.href)).sort((a, b) => b.href.length - a.href.length)[0];
}

export function findNavGroup(pathname: string): NavGroup | undefined {
  const item = findNavItem(pathname);
  return item ? NAV_GROUPS.find((g) => g.items.includes(item)) : undefined;
}

export interface Crumb {
  label: string;
  href?: string;
}

/** Breadcrumb trail: group, page, and (for dynamic routes) the detail page. */
export function breadcrumbFor(pathname: string): Crumb[] {
  const extra = EXTRA_CRUMBS.find((e) => pathname.startsWith(e.prefix) && pathname.length > e.prefix.length);
  // A detail page (e.g. /assess/scans/<id>) has no nav entry of its own: place it under its parent.
  const base = extra ? extra.parent : pathname;
  const item = findNavItem(base);
  const group = findNavGroup(base);
  if (!item || !group) return [{ label: "LatticeZero", href: "/" }];
  const trail: Crumb[] = [];
  if (item.href !== "/") trail.push({ label: group.label });
  trail.push(extra ? { label: item.label, href: item.href } : { label: item.label });
  if (extra) trail.push({ label: extra.label });
  return trail;
}
