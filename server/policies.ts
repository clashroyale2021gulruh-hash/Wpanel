import type { AdminAccount, AdminPermissions, ProtocolType, VpnServer, VpnUser } from '../src/types.ts';

const GIB = 1024 * 1024 * 1024;

export function isOwner(actor: Pick<AdminAccount, 'role'>): boolean {
  return actor.role === 'owner';
}

export function hasAdminPermission(
  actor: Pick<AdminAccount, 'role' | 'permissions'>,
  permission: keyof AdminPermissions
): boolean {
  if (actor.role === 'owner') return true;
  return Boolean(actor.permissions?.[permission]);
}

export function canAdminAccessUser(
  actor: Pick<AdminAccount, 'id' | 'role' | 'canManageAllUsers'>,
  user: Pick<VpnUser, 'ownerAdminId'>
): boolean {
  if (actor.role === 'owner' || actor.canManageAllUsers) return true;
  return user.ownerAdminId === actor.id;
}

export function canAdminAccessServer(
  actor: Pick<AdminAccount, 'role' | 'limits'>,
  serverId: string
): boolean {
  if (actor.role === 'owner') return true;
  return actor.limits.allowedServerIds.includes(serverId);
}

export interface LimitCheckResult {
  allowed: boolean;
  error?: string;
}

export function checkAdminLimitsForUserCreate(
  actor: AdminAccount,
  ownedUsers: VpnUser[],
  payload: {
    trafficLimitGb: number | null;
    allowedServerIds: string[];
    protocol: ProtocolType;
  },
  serverById: Map<string, Pick<VpnServer, 'id' | 'name' | 'maxUsers' | 'enabled'>>,
  activeCountByServer: Map<string, number>
): LimitCheckResult {
  if (actor.role !== 'owner') {
    // 1. Max users quota
    if (actor.limits.maxUsers !== null && ownedUsers.length >= actor.limits.maxUsers) {
      return {
        allowed: false,
        error: `Admin user limit reached (${ownedUsers.length}/${actor.limits.maxUsers}). Contact the owner to raise your quota.`,
      };
    }

    // 2. Allowed protocols
    if (!actor.limits.allowedProtocols.includes(payload.protocol)) {
      return {
        allowed: false,
        error: `Protocol "${payload.protocol}" is not permitted for your account. Allowed: ${actor.limits.allowedProtocols.join(', ')}.`,
      };
    }

    // 3. Allowed servers
    for (const sid of payload.allowedServerIds) {
      if (!actor.limits.allowedServerIds.includes(sid)) {
        const srv = serverById.get(sid);
        return {
          allowed: false,
          error: `You do not have permission to assign server "${srv?.name || sid}".`,
        };
      }
    }

    // 4. Max total traffic (GB) across owned users
    if (actor.limits.maxTotalTrafficGb !== null) {
      const existingAllocatedGb = ownedUsers.reduce((sum, u) => {
        if (u.trafficLimitGb !== null && u.trafficLimitGb > 0) return sum + u.trafficLimitGb;
        return sum + (u.uploadBytes + u.downloadBytes) / GIB;
      }, 0);
      if (payload.trafficLimitGb === null) {
        return {
          allowed: false,
          error: `Your account has a total traffic quota of ${actor.limits.maxTotalTrafficGb} GB, so you must assign a finite traffic limit to new users.`,
        };
      }
      if (existingAllocatedGb + payload.trafficLimitGb > actor.limits.maxTotalTrafficGb) {
        return {
          allowed: false,
          error: `Traffic quota exceeded: existing ${existingAllocatedGb.toFixed(1)} GB + requested ${payload.trafficLimitGb} GB > limit ${actor.limits.maxTotalTrafficGb} GB.`,
        };
      }
    }
  }

  // Per-server maxUsers capacity check
  for (const sid of payload.allowedServerIds) {
    const srv = serverById.get(sid);
    if (!srv) {
      return { allowed: false, error: `Selected server "${sid}" does not exist.` };
    }
    if (srv.maxUsers !== null) {
      const current = activeCountByServer.get(sid) || 0;
      if (current >= srv.maxUsers) {
        return {
          allowed: false,
          error: `Server "${srv.name}" is at user capacity (${current}/${srv.maxUsers}).`,
        };
      }
    }
  }

  return { allowed: true };
}

export function checkAdminLimitsForUserUpdate(
  actor: AdminAccount,
  ownedUsers: VpnUser[],
  targetUser: VpnUser,
  patch: {
    trafficLimitGb?: number | null;
    allowedServerIds?: string[];
    protocol?: ProtocolType;
  },
  serverById: Map<string, Pick<VpnServer, 'id' | 'name' | 'maxUsers' | 'enabled'>>,
  activeCountByServer: Map<string, number>
): LimitCheckResult {
  if (!canAdminAccessUser(actor, targetUser)) {
    return { allowed: false, error: 'You do not have permission to modify this user.' };
  }

  if (actor.role !== 'owner') {
    if (patch.protocol && !actor.limits.allowedProtocols.includes(patch.protocol)) {
      return {
        allowed: false,
        error: `Protocol "${patch.protocol}" is not permitted for your account.`,
      };
    }

    if (patch.allowedServerIds) {
      for (const sid of patch.allowedServerIds) {
        if (!actor.limits.allowedServerIds.includes(sid)) {
          const srv = serverById.get(sid);
          return {
            allowed: false,
            error: `You do not have permission to assign server "${srv?.name || sid}".`,
          };
        }
      }
    }

    if (patch.trafficLimitGb !== undefined && actor.limits.maxTotalTrafficGb !== null) {
      if (patch.trafficLimitGb === null) {
        return {
          allowed: false,
          error: `Unlimited traffic is not allowed under your ${actor.limits.maxTotalTrafficGb} GB admin quota.`,
        };
      }
      const otherUsersGb = ownedUsers
        .filter((u) => u.id !== targetUser.id)
        .reduce((sum, u) => {
          if (u.trafficLimitGb !== null && u.trafficLimitGb > 0) return sum + u.trafficLimitGb;
          return sum + (u.uploadBytes + u.downloadBytes) / GIB;
        }, 0);
      if (otherUsersGb + patch.trafficLimitGb > actor.limits.maxTotalTrafficGb) {
        return {
          allowed: false,
          error: `Traffic quota exceeded: ${otherUsersGb.toFixed(1)} GB allocated + ${patch.trafficLimitGb} GB > ${actor.limits.maxTotalTrafficGb} GB.`,
        };
      }
    }
  }

  if (patch.allowedServerIds) {
    for (const sid of patch.allowedServerIds) {
      const srv = serverById.get(sid);
      if (!srv) {
        return { allowed: false, error: `Selected server "${sid}" does not exist.` };
      }
      const alreadyAssigned = targetUser.allowedServerIds.includes(sid);
      if (!alreadyAssigned && srv.maxUsers !== null) {
        const current = activeCountByServer.get(sid) || 0;
        if (current >= srv.maxUsers) {
          return {
            allowed: false,
            error: `Server "${srv.name}" is at user capacity (${current}/${srv.maxUsers}).`,
          };
        }
      }
    }
  }

  return { allowed: true };
}
