export interface ModuleNavItem {
  href: string;
  label: string;
}

export const NEXUS_BASE_NAV: ModuleNavItem[] = [
  { href: '/nexus', label: 'Dashboard' },
  { href: '/nexus/profile', label: 'Profile' },
  { href: '/nexus/directory', label: 'Directory' },
];

export function nexusNav(permissions: string[] = [], adminCapabilities: string[] = []): ModuleNavItem[] {
  const canManageAdmins = adminCapabilities.includes('manage_admins');
  const canViewRoles = canManageAdmins || adminCapabilities.includes('assign_roles');
  const canManageOrgs = adminCapabilities.includes('manage_organisation');
  const canAudit = canManageAdmins || adminCapabilities.includes('view_security_audit');
  void permissions;

  return [
    ...NEXUS_BASE_NAV,
    ...(canViewRoles ? [{ href: '/nexus/admin/roles', label: 'Roles' }] : []),
    ...(canManageOrgs ? [{ href: '/nexus/admin/orgs', label: 'Orgs' }] : []),
    ...(canManageAdmins ? [{ href: '/nexus/admin/administrators', label: 'Administrators' }] : []),
    ...(canAudit ? [{ href: '/nexus/admin/audit', label: 'Audit' }] : []),
  ];
}
