// The registry names lucide icons in kebab case ("hard-drive"). Import the ones it uses so the bundle stays small.
import {
  AppWindow, ArrowLeftRight, BatteryCharging, Box, Boxes, Building2, Cable, CalendarClock, CircuitBoard, ClipboardList, Cloud, Combine,
  ConciergeBell, Contact, Copy, Crosshair, Database, DoorOpen, EthernetPort, Factory, Fingerprint, FolderTree, Folders, GitBranch, GitFork,
  Globe, Group, HardDrive, Hash, History, IdCard, KeyRound, Landmark, Layers, Layers2, ListOrdered, MapPin, Milestone, Monitor, Network,
  NotebookPen, Package, PackagePlus, PanelBottom, PanelTop, Plug, PlugZap, Puzzle, RadioTower, Repeat, Route, Ruler, Server, Shield,
  ShieldCheck, SlidersHorizontal, Split, SquareDashed, SquareStack, SquareTerminal, Tag, Tags, Terminal, Unplug, UserCheck, UserCog, Users,
  Waypoints, Wifi, Zap, ZapOff, type LucideIcon,
} from "lucide-react";

const ICONS: Record<string, LucideIcon> = {
  "app-window": AppWindow, "arrow-left-right": ArrowLeftRight, "battery-charging": BatteryCharging, boxes: Boxes, "building-2": Building2,
  cable: Cable, "calendar-clock": CalendarClock, "circuit-board": CircuitBoard, "clipboard-list": ClipboardList, cloud: Cloud, combine: Combine,
  "concierge-bell": ConciergeBell, contact: Contact, copy: Copy, crosshair: Crosshair, database: Database, "door-open": DoorOpen,
  "ethernet-port": EthernetPort, factory: Factory, fingerprint: Fingerprint, "folder-tree": FolderTree, folders: Folders, "git-branch": GitBranch,
  "git-fork": GitFork, globe: Globe, group: Group, "hard-drive": HardDrive, hash: Hash, history: History, "id-card": IdCard, "key-round": KeyRound,
  landmark: Landmark, layers: Layers, "layers-2": Layers2, "list-ordered": ListOrdered, "map-pin": MapPin, milestone: Milestone, monitor: Monitor,
  network: Network, "notebook-pen": NotebookPen, package: Package, "package-plus": PackagePlus, "panel-bottom": PanelBottom, "panel-top": PanelTop,
  plug: Plug, "plug-zap": PlugZap, puzzle: Puzzle, "radio-tower": RadioTower, repeat: Repeat, route: Route, ruler: Ruler, server: Server,
  shield: Shield, "shield-check": ShieldCheck, "sliders-horizontal": SlidersHorizontal, split: Split, "square-dashed": SquareDashed,
  "square-stack": SquareStack, "square-terminal": SquareTerminal, tag: Tag, tags: Tags, terminal: Terminal, unplug: Unplug,
  "user-check": UserCheck, "user-cog": UserCog, users: Users, waypoints: Waypoints, wifi: Wifi, zap: Zap, "zap-off": ZapOff,
};

/** Icon for a registry entry; unknown names fall back to a neutral box. */
export function nbIcon(name: string | undefined): LucideIcon {
  return (name && ICONS[name]) || Box;
}
