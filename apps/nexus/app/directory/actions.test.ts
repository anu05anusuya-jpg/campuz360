import { beforeEach, describe, expect, it, vi } from 'vitest';

const { revalidatePathMock, requireAdminCapabilityMock } = vi.hoisted(() => ({
  revalidatePathMock: vi.fn(),
  requireAdminCapabilityMock: vi.fn(),
}));

vi.mock('next/cache', () => ({
  revalidatePath: revalidatePathMock,
}));

vi.mock('../../lib/admin-grants-server', () => ({
  requireAdminCapability: requireAdminCapabilityMock,
}));

import { unsuspendUserAction } from './actions';

const ADMIN_ID = '11111111-1111-4111-8111-111111111111';
const TARGET_ID = '22222222-2222-4222-8222-222222222222';

function makeFormData(userId?: string): FormData {
  const fd = new FormData();
  if (userId !== undefined) fd.set('userId', userId);
  return fd;
}

function makeSupabaseMock({
  updatedRow = { id: TARGET_ID } as { id: string } | null,
  updateError = null as { message: string } | null,
  auditError = null as { message: string } | null,
} = {}) {
  const maybeSingle = vi.fn().mockResolvedValue({ data: updatedRow, error: updateError });
  const select = vi.fn().mockReturnValue({ maybeSingle });
  const eqIsActive = vi.fn().mockReturnValue({ select });
  const eqId = vi.fn().mockReturnValue({ eq: eqIsActive });
  const update = vi.fn().mockReturnValue({ eq: eqId });
  const insert = vi.fn().mockResolvedValue({ error: auditError });

  const from = vi.fn((table: string) => {
    if (table === 'profiles') return { update };
    if (table === 'audit_events') return { insert };
    throw new Error(`Unexpected table access: ${table}`);
  });

  return {
    client: { from },
    spies: { from, update, eqId, eqIsActive, select, maybeSingle, insert },
  };
}

describe('unsuspendUserAction', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('unsuspends a suspended user when called by an active manage_users admin', async () => {
    const { client, spies } = makeSupabaseMock({ updatedRow: { id: TARGET_ID } });
    requireAdminCapabilityMock.mockResolvedValue({
      ok: true,
      user: { id: ADMIN_ID },
      supabase: client,
      capabilities: ['manage_users'],
    });

    await unsuspendUserAction(makeFormData(TARGET_ID));

    expect(requireAdminCapabilityMock).toHaveBeenCalledWith('manage_users');
    expect(spies.from).toHaveBeenCalledWith('profiles');
    expect(spies.from).not.toHaveBeenCalledWith('user_roles');
    expect(spies.update).toHaveBeenCalledWith({
      is_active: true,
      updated_at: expect.any(String),
    });
    expect(spies.eqId).toHaveBeenCalledWith('id', TARGET_ID);
    expect(spies.eqIsActive).toHaveBeenCalledWith('is_active', false);
    expect(spies.insert).toHaveBeenCalledWith({
      actor_id: ADMIN_ID,
      target_id: TARGET_ID,
      action: 'user.unsuspend',
      meta: {},
    });
    expect(revalidatePathMock).toHaveBeenCalledWith('/directory');
    expect(revalidatePathMock).toHaveBeenCalledWith('/');
  });

  it('blocks callers without manage_users (including legacy nexus.admin)', async () => {
    requireAdminCapabilityMock.mockResolvedValue({
      ok: false,
      status: 403,
      error: 'Insufficient administrator capability.',
    });

    const result = await unsuspendUserAction(makeFormData(TARGET_ID));

    expect(result).toMatchObject({ ok: false });
    expect(requireAdminCapabilityMock).toHaveBeenCalledWith('manage_users');
    expect(revalidatePathMock).not.toHaveBeenCalled();
  });

  it('blocks suspended admin callers when requireAdminCapability returns 401', async () => {
    requireAdminCapabilityMock.mockResolvedValue({
      ok: false,
      status: 401,
      error: 'Authentication required for an active account.',
    });

    const result = await unsuspendUserAction(makeFormData(TARGET_ID));

    expect(result).toMatchObject({ ok: false, title: 'Sign in required' });
    expect(revalidatePathMock).not.toHaveBeenCalled();
  });

  it('prevents self-unsuspend even when manage_users is active', async () => {
    const { client, spies } = makeSupabaseMock();
    requireAdminCapabilityMock.mockResolvedValue({
      ok: true,
      user: { id: TARGET_ID },
      supabase: client,
      capabilities: ['manage_users'],
    });

    await unsuspendUserAction(makeFormData(TARGET_ID));

    expect(spies.update).not.toHaveBeenCalled();
    expect(spies.insert).not.toHaveBeenCalled();
    expect(revalidatePathMock).not.toHaveBeenCalled();
  });

  it('returns early for unauthenticated callers', async () => {
    requireAdminCapabilityMock.mockResolvedValue({
      ok: false,
      status: 401,
      error: 'Authentication required for an active account.',
    });

    await unsuspendUserAction(makeFormData(TARGET_ID));

    expect(revalidatePathMock).not.toHaveBeenCalled();
  });

  it('returns early for missing or invalid UUID userId', async () => {
    await unsuspendUserAction(makeFormData());
    await unsuspendUserAction(makeFormData('not-a-uuid'));

    expect(requireAdminCapabilityMock).not.toHaveBeenCalled();
    expect(revalidatePathMock).not.toHaveBeenCalled();
  });

  it('does not log duplicate audit events or revalidate when target is already active', async () => {
    const { client, spies } = makeSupabaseMock({ updatedRow: null });
    requireAdminCapabilityMock.mockResolvedValue({
      ok: true,
      user: { id: ADMIN_ID },
      supabase: client,
      capabilities: ['manage_users'],
    });

    await unsuspendUserAction(makeFormData(TARGET_ID));

    expect(spies.update).toHaveBeenCalled();
    expect(spies.insert).not.toHaveBeenCalled();
    expect(revalidatePathMock).not.toHaveBeenCalled();
  });

  it('does not log audit event or revalidate when profile update fails', async () => {
    const { client, spies } = makeSupabaseMock({
      updatedRow: null,
      updateError: { message: 'insufficient privilege' },
    });
    requireAdminCapabilityMock.mockResolvedValue({
      ok: true,
      user: { id: ADMIN_ID },
      supabase: client,
      capabilities: ['manage_users'],
    });

    await unsuspendUserAction(makeFormData(TARGET_ID));

    expect(spies.update).toHaveBeenCalled();
    expect(spies.insert).not.toHaveBeenCalled();
    expect(revalidatePathMock).not.toHaveBeenCalled();
  });

  it('returns a warning instead of silent success when audit insert fails', async () => {
    const { client } = makeSupabaseMock({ auditError: { message: 'audit down' } });
    requireAdminCapabilityMock.mockResolvedValue({
      ok: true,
      user: { id: ADMIN_ID },
      supabase: client,
      capabilities: ['manage_users'],
    });

    const result = await unsuspendUserAction(makeFormData(TARGET_ID));

    expect(result).toMatchObject({
      ok: true,
      tone: 'warning',
      description: 'The account is active again, but the audit entry could not be recorded.',
    });
    expect(revalidatePathMock).toHaveBeenCalledWith('/directory');
  });
});
