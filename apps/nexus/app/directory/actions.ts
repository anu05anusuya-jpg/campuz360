'use server';

import { revalidatePath } from 'next/cache';
import { z } from 'zod';
import { campusFail, campusNowIso, campusOk } from '@campuz360/ui';
import { requireAdminCapability } from '../../lib/admin-grants-server';

const unsuspendUserSchema = z.object({
  userId: z.string().uuid(),
});

export async function unsuspendUserAction(formData: FormData) {
  const parsed = unsuspendUserSchema.safeParse({
    userId: formData.get('userId'),
  });
  if (!parsed.success) return campusFail('Could not unsuspend account', 'Choose a valid user.');

  const auth = await requireAdminCapability('manage_users');
  if (!auth.ok) {
    if (auth.status === 401) return campusFail('Sign in required');
    return campusFail('Not allowed', 'Only active admins with manage_users can unsuspend accounts.');
  }

  const targetId = parsed.data.userId;
  if (targetId === auth.user.id) return campusFail('Could not unsuspend account', 'You cannot unsuspend your own account.');

  const { supabase, user } = auth;
  const { data: updated, error } = await supabase
    .from('profiles')
    .update({
      is_active: true,
      updated_at: campusNowIso(),
    })
    .eq('id', targetId)
    .eq('is_active', false)
    .select('id')
    .maybeSingle();
  if (error || !updated) return campusFail('Could not unsuspend account', 'The account may already be active.');

  const { error: auditError } = await supabase.from('audit_events').insert({
    actor_id: user.id,
    target_id: targetId,
    action: 'user.unsuspend',
    meta: {},
  });

  revalidatePath('/directory');
  revalidatePath('/');
  if (auditError) {
    return campusOk('Account unsuspended', {
      tone: 'warning',
      description: 'The account is active again, but the audit entry could not be recorded.',
    });
  }
  return campusOk('Account unsuspended', { description: 'The person can sign in again.' });
}
