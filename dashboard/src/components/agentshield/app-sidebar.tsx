import { Link, useRouterState } from "@tanstack/react-router";
import { Activity, FileCode2, GitBranch, LayoutDashboard, ScrollText, Swords } from "lucide-react";

import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar";

import { BrandMark } from "./brand-mark";

const items = [
  { title: "Security Overview", to: "/", icon: LayoutDashboard },
  { title: "Live Monitor", to: "/monitor", icon: Activity },
  { title: "Causal Traces", to: "/traces", icon: GitBranch },
  { title: "Attack Simulator", to: "/simulator", icon: Swords },
  { title: "Policies & Approvals", to: "/policies", icon: FileCode2 },
  { title: "Audit Logs", to: "/audit", icon: ScrollText },
] as const;

export function AppSidebar() {
  const path = useRouterState({ select: (state) => state.location.pathname });
  const { setOpenMobile } = useSidebar();

  return (
    <Sidebar collapsible="icon">
      <SidebarHeader className="border-b border-sidebar-border">
        <Link to="/" className="flex h-12 items-center gap-3 px-1 group-data-[collapsible=icon]:px-0">
          <BrandMark className="size-8 shrink-0" />
          <span className="min-w-0 group-data-[collapsible=icon]:hidden">
            <span className="block font-display text-base font-bold leading-tight tracking-[0.14em]">
              VAJRA
            </span>
            <span className="block text-xs text-primary">AgentShield</span>
          </span>
        </Link>
      </SidebarHeader>
      <SidebarContent>
        <SidebarGroup>
          <SidebarGroupLabel>Security operations</SidebarGroupLabel>
          <SidebarGroupContent>
            <SidebarMenu className="gap-1">
              {items.map((item) => (
                <SidebarMenuItem key={item.to}>
                  <SidebarMenuButton
                    asChild
                    isActive={path === item.to}
                    tooltip={item.title}
                    className="h-10 data-[active=true]:text-primary"
                  >
                    <Link to={item.to} onClick={() => setOpenMobile(false)}>
                      <item.icon />
                      <span>{item.title}</span>
                    </Link>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>
      <SidebarFooter className="border-t border-sidebar-border group-data-[collapsible=icon]:hidden">
        <p className="px-2 py-1 text-xs leading-relaxed text-muted-foreground">
          AI agent security gateway against prompt injection, unsafe tool use and data theft.
        </p>
      </SidebarFooter>
    </Sidebar>
  );
}
