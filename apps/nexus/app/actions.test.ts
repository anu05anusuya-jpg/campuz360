import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  requireAdminCapability: vi.fn(),
  revalidatePath: vi.fn(),
}));

vi.mock('../lib/admin-grants-server', () => ({
  requireAdminCapability: mocks.requireAdminCapability,
}));
vi.mock('next/cache', () => ({ revalidatePath: mocks.revalidatePath }));
vi.mock('@campuz360/auth/server', () => ({
  createClient: vi.fn(),
}));

import { assignRoleAction, suspendUserAction } from './actions';

const ADMIN_ID = '11111111-1111-4111-8111-111111111111';
const TARGET_ID = '22222222-2222-4222-8222-222222222222';
const ROLE_ID = '33333333-3333-4333-8333-333333333333';

function form(entries: Record<string, string>) {
  const fd = new FormData();
  for (const [k, v] of Object.entries(entries)) fd.set(k, v);
  return fd;
}

function mockRoleSupabase({
  roleKey,
  capabilities,
  auditError = null as { message: string } | null,
}: {
  roleKey: string;
  capabilities: string[];
  auditError?: { message: string } | null;
}) {
  const insertRole = vi.fn().mockResolvedValue({ error: null });
  const insertAudit = vi.fn().mockResolvedValue({ error: auditError });
  mocks.requireAdminCapability.mockResolvedValue({
    ok: true,
    user: { id: ADMIN_ID },
    capabilities,
    supabase: {
      from: (table: string) => {
        if (table === 'roles') {
          return {
            select: () => ({
              eq: () => ({ maybeSingle: vi.fn().mockResolvedValue({ data: { key: roleKey }, error: null }) }),
            }),
          };
        }
        if (table === 'user_roles') return { insert: insertRole };
        return { insert: insertAudit };
      },
    },
  });
  return { insertRole, insertAudit };
}

describe('assignRoleAction and suspendUserAction capability isolation (AUT-05)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('rejects callers with no relevant capability when assigning roles', async () => {
    mocks.requireAdminCapability.mockResolvedValue({ ok: false, status: 403, error: 'Forbidden' });
    const result = await assignRoleAction(form({ userId: TARGET_ID, roleId: ROLE_ID }));
    expect(result).toMatchObject({ ok: false, title: 'Not allowed' });
    expect(mocks.requireAdminCapability).toHaveBeenCalledWith(['assign_roles', 'manage_admins']);
  });

  it('allows assign_roles-only admins to assign ordinary academic roles', async () => {
    const { insertRole, insertAudit } = mockRoleSupabase({ roleKey: 'user', capabilities: ['assign_roles'] });
    const result = await assignRoleAction(form({ userId: TARGET_ID, roleId: ROLE_ID }));
    expect(result).toMatchObject({ ok: true, title: 'Role granted' });
    expect(insertRole).toHaveBeenCalled();
    expect(insertAudit).toHaveBeenCalledWith(expect.objectContaining({ action: 'role.grant', target_id: TARGET_ID }));
  });

  it('allows manage_admins-only admins to assign ordinary academic roles', async () => {
    const { insertRole } = mockRoleSupabase({ roleKey: 'user', capabilities: ['manage_admins'] });
    const result = await assignRoleAction(form({ userId: TARGET_ID, roleId: ROLE_ID }));
    expect(result).toMatchObject({ ok: true, title: 'Role granted' });
    expect(insertRole).toHaveBeenCalled();
  });

  it('blocks assign_roles-only admins from granting platform_admin', async () => {
    const { insertRole } = mockRoleSupabase({ roleKey: 'platform_admin', capabilities: ['assign_roles'] });
    const result = await assignRoleAction(form({ userId: TARGET_ID, roleId: ROLE_ID }));
    expect(result).toMatchObject({ ok: false, title: 'Not allowed' });
    expect(insertRole).not.toHaveBeenCalled();
  });

  it('allows manage_admins holders to assign platform_admin and warns when audit insert fails', async () => {
    const okMock = mockRoleSupabase({ roleKey: 'platform_admin', capabilities: ['manage_admins'] });
    const okResult = await assignRoleAction(form({ userId: TARGET_ID, roleId: ROLE_ID }));
    expect(okResult).toMatchObject({ ok: true, title: 'Role granted' });
    expect(okMock.insertAudit).toHaveBeenCalledWith(expect.objectContaining({ action: 'role.grant', target_id: TARGET_ID }));

    mockRoleSupabase({ roleKey: 'user', capabilities: ['assign_roles'], auditError: { message: 'audit down' } });
    const warnResult = await assignRoleAction(form({ userId: TARGET_ID, roleId: ROLE_ID }));
    expect(warnResult).toMatchObject({
      ok: true,
      tone: 'warning',
      description: 'The role was granted, but the audit entry could not be recorded.',
    });
  });

  it('rejects suspend callers without manage_users and surfaces last-admin protection', async () => {
    mocks.requireAdminCapability.mockResolvedValueOnce({ ok: false, status: 403, error: 'Forbidden' });
    expect(await suspendUserAction(form({ userId: TARGET_ID }))).toMatchObject({ ok: false, title: 'Not allowed' });
    expect(mocks.requireAdminCapability).toHaveBeenCalledWith('manage_users');

    mocks.requireAdminCapability.mockResolvedValueOnce({
      ok: true,
      user: { id: ADMIN_ID },
      capabilities: ['manage_users'],
      supabase: {
        from: () => ({
          update: () => ({
            eq: vi.fn().mockResolvedValue({
              error: { code: 'P0001', message: 'Cannot suspend the final active administrator' },
            }),
          }),
        }),
      },
    });
    const protectedResult = await suspendUserAction(form({ userId: TARGET_ID }));
    expect(protectedResult).toMatchObject({
      ok: false,
      title: 'Cannot suspend the final active administrator',
    });
  });
});
