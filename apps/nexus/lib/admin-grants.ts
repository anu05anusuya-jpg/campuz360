import { z } from 'zod';

export const ADMIN_CAPABILITIES = [
  'manage_admins',
  'manage_users',
  'assign_roles',
  'manage_organisation',
  'view_security_audit',
] as const;

export type AdminCapability = (typeof ADMIN_CAPABILITIES)[number];

export interface AdminCapabilityMeta {
  key: AdminCapability;
  label: string;
  description: string;
}

export const ADMIN_CAPABILITY_CATALOG: readonly AdminCapabilityMeta[] = [
  {
    key: 'manage_admins',
    label: 'Manage administrators',
    description: 'Grant and revoke privileged Campuz Admin capability sets.',
  },
  {
    key: 'manage_users',
    label: 'Manage users',
    description: 'Create, suspend, unsuspend, and manage campus user accounts.',
  },
  {
    key: 'assign_roles',
    label: 'Assign roles',
    description: 'Assign and revoke academic and module-level roles.',
  },
  {
    key: 'manage_organisation',
    label: 'Manage organisation',
    description: 'Create and update organizational units and memberships.',
  },
  {
    key: 'view_security_audit',
    label: 'View security audit',
    description: 'Inspect sensitive security audit logs and admin grant history.',
  },
] as const;

const CAPABILITY_LABEL_MAP = new Map<string, string>(
  ADMIN_CAPABILITY_CATALOG.map((item) => [item.key, item.label]),
);

export function formatAdminCapability(capability: string): string {
  return CAPABILITY_LABEL_MAP.get(capability) ?? capability;
}

export const optionalIsoDateSchema = z
  .string()
  .trim()
  .optional()
  .transform((value) => (value ? value : null))
  .refine((value) => value === null || !Number.isNaN(Date.parse(value)), {
    message: 'Enter a valid date and time.',
  });

export const grantAdminSchema = z
  .object({
    granteeId: z.string().uuid('Select a valid account.'),
    capability: z.enum(ADMIN_CAPABILITIES, {
      errorMap: () => ({ message: 'Select a valid admin capability.' }),
    }),
    campusScope: z
      .string()
      .trim()
      .max(80, 'Campus scope must be 80 characters or fewer.')
      .optional()
      .transform((value) => (value ? value : null)),
    validFrom: optionalIsoDateSchema,
    validTo: optionalIsoDateSchema,
    reason: z
      .string()
      .trim()
      .min(5, 'Provide a reason of at least 5 characters.')
      .max(500, 'Reason must be 500 characters or fewer.'),
    confirmed: z.literal(true, {
      errorMap: () => ({ message: 'Confirm this privileged grant before continuing.' }),
    }),
  })
  .refine(
    (data) => {
      if (!data.validTo) return true;
      const startMs = data.validFrom ? Date.parse(data.validFrom) : Date.now();
      return Date.parse(data.validTo) > startMs;
    },
    { message: 'Expiry must be after the start date.', path: ['validTo'] },
  );

export const revokeAdminSchema = z.object({
  grantId: z.string().uuid('Select a valid grant.'),
  reason: z
    .string()
    .trim()
    .min(5, 'Provide a revocation reason of at least 5 characters.')
    .max(500, 'Reason must be 500 characters or fewer.'),
  confirmed: z.literal(true, {
    errorMap: () => ({ message: 'Confirm this revocation before continuing.' }),
  }),
});

export const bootstrapAdminSchema = z.object({
  targetUserId: z.string().uuid('Provide a valid target user UUID.'),
  reason: z
    .string()
    .trim()
    .min(5, 'Provide a reason of at least 5 characters.')
    .max(500, 'Reason must be 500 characters or fewer.')
    .default('Initial platform administrator bootstrap'),
});

export type GrantAdminInput = z.infer<typeof grantAdminSchema>;
export type RevokeAdminInput = z.infer<typeof revokeAdminSchema>;

export interface AdminGrantRow {
  id: string;
  grantor_id: string | null;
  grantee_id: string;
  capability: AdminCapability;
  campus_scope: string | null;
  status: 'active' | 'revoked';
  valid_from: string;
  valid_to: string | null;
  reason: string;
  revoked_by: string | null;
  revoked_at: string | null;
  revoke_reason: string | null;
  created_at: string;
}

export type EffectiveGrantStatus = 'active' | 'scheduled' | 'expired' | 'revoked';

export function getEffectiveGrantStatus(
  grant: Pick<AdminGrantRow, 'status' | 'valid_from' | 'valid_to'>,
  nowMs = Date.now(),
): EffectiveGrantStatus {
  if (grant.status === 'revoked') return 'revoked';
  if (Date.parse(grant.valid_from) > nowMs) return 'scheduled';
  if (grant.valid_to && Date.parse(grant.valid_to) <= nowMs) return 'expired';
  return 'active';
}
