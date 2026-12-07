import { normalizeCidr, parseCidr } from 'cidr-tools';
import z from 'zod';

import { CONFIG_FORMAT_SELECTIONS, CONFIG_FORMATS } from '../types/runtime';

import { regionalCountries } from './regionalCountries';

const LINUX_INTERFACE_NAME_MAX_BYTES = 15;
const ROUTING_SLOT_MIN = 1;
const ROUTING_SLOT_MAX = 999;
const ROUTING_GROUP_EXIT_LIMIT = 16;
const ROUTING_GROUP_PREFIX_LIMIT = 64;
const ROUTING_GROUP_MEMBER_LIMIT = 1024;
const ROUTING_GROUP_RULE_LIMIT = 4096;
const ROUTING_GLOBAL_RULE_LIMIT = 20000;

function hasUsableServerAndClientAddresses(value: string) {
  try {
    const parsed = parseCidr(value);
    return parsed.end - parsed.start >= 3n;
  } catch {
    // Zod runs sibling refinements even when the CIDR syntax check fails.
    return false;
  }
}

function isCidrVersion(value: string, version: 4 | 6) {
  try {
    // cidr-tools clamps out-of-range lengths. Validate the operator's actual
    // suffix before parsing so an invalid policy cannot silently change scope.
    const parts = value.split('/');
    if (
      parts.length !== 2 ||
      !/^\d{1,3}$/.test(parts[1]!) ||
      Number(parts[1]) > (version === 4 ? 32 : 128)
    )
      return false;
    const parsed = parseCidr(value);
    return parsed.version === version && parsed.prefixPresent;
  } catch {
    return false;
  }
}

const LinuxIdentifierSchema = z
  .string()
  .min(1)
  .refine(
    (value) => value.length <= LINUX_INTERFACE_NAME_MAX_BYTES,
    'Linux interface names must be at most 15 bytes'
  )
  .regex(
    /^[A-Za-z0-9_.-]+$/,
    'Linux interface names may contain only letters, digits, underscore, dot, and hyphen'
  )
  .refine((value) => value !== '.' && value !== '..', 'Invalid Linux name');

export const InterfaceNameSchema = LinuxIdentifierSchema;
export const NetworkDeviceSchema = LinuxIdentifierSchema;

function cidrSchema(version: 4 | 6) {
  return z
    .string()
    .refine(
      (value) => isCidrVersion(value, version),
      `Expected an IPv${version} CIDR`
    )
    .refine(
      hasUsableServerAndClientAddresses,
      'CIDR must contain addresses for the network, server, client, and boundary'
    )
    .transform((value) => normalizeCidr(value));
}

export const Ipv4CidrSchema = cidrSchema(4);
export const Ipv6CidrSchema = cidrSchema(6);
export const OptionalIpv6CidrSchema = z
  .union([Ipv6CidrSchema, z.literal(''), z.null()])
  .transform((value) => value || null);
export const RoutingGroupPrefixSchema = z
  .string()
  .refine((value) => isCidrVersion(value, 4), 'Expected an IPv4 CIDR')
  .transform((value) => normalizeCidr(value));

export const ServerAllowedIpPrefixSchema = z
  .string()
  .trim()
  .refine(
    (value) => isCidrVersion(value, 4) || isCidrVersion(value, 6),
    'zod.client.serverAllowedIpCidr'
  )
  .pipe(
    z
      .string()
      .refine(
        (value) => Number(value.split('/')[1]) !== 0,
        'zod.client.serverAllowedIpDefaultRoute'
      )
  )
  .transform((value) => normalizeCidr(value));

export const ServerAllowedIpsSchema = z
  .array(ServerAllowedIpPrefixSchema)
  .transform((prefixes) => [...new Set(prefixes)]);

export const ConfigFormatSchema = z.enum(CONFIG_FORMAT_SELECTIONS);
export const ConcreteConfigFormatSchema = z.enum(CONFIG_FORMATS);

export const RoutingSlotSchema = z
  .number()
  .int()
  .min(ROUTING_SLOT_MIN)
  .max(ROUTING_SLOT_MAX);

const RoutingGroupExitSchema = z.object({
  clientId: z.number().int().positive(),
  priority: z.number().int().nonnegative(),
  enabled: z.boolean(),
});

const RoutingGroupNameSchema = z
  .string()
  .trim()
  .min(1)
  .max(128)
  .regex(
    // eslint-disable-next-line no-control-regex
    /^[^\x00-\x1f\x7f]+$/,
    'Routing group names cannot contain control characters'
  );

export const RoutingGroupSchema = z
  .object({
    name: RoutingGroupNameSchema,
    enabled: z.boolean(),
    exits: z.array(RoutingGroupExitSchema).max(ROUTING_GROUP_EXIT_LIMIT),
    natEnabled: z.boolean(),
    allExitsDownPolicy: z.enum(['block', 'host']),
    destinationCountries: z
      .array(z.enum(regionalCountries))
      .max(regionalCountries.length)
      .refine((codes) => new Set(codes).size === codes.length)
      .transform((codes) => codes.sort())
      .optional(),
    routedIpv4Prefixes: z
      .array(RoutingGroupPrefixSchema)
      .max(ROUTING_GROUP_PREFIX_LIMIT)
      .transform((prefixes) => [...new Set(prefixes)]),
    // Omitted updates preserve storage; only create supplies the empty default.
    excludedIpv4Prefixes: z
      .array(RoutingGroupPrefixSchema)
      .max(ROUTING_GROUP_PREFIX_LIMIT)
      .transform((prefixes) => [...new Set(prefixes)])
      .optional(),
    memberClientIds: z
      .array(z.number().int().positive())
      .max(ROUTING_GROUP_MEMBER_LIMIT)
      .transform((clientIds) => [...new Set(clientIds)]),
  })
  .superRefine((group, context) => {
    const exitClientIds = new Set<number>();
    const exitPriorities = new Set<number>();

    for (const exit of group.exits) {
      if (exitClientIds.has(exit.clientId)) {
        context.addIssue({
          code: 'custom',
          path: ['exits'],
          message: 'Exit clients must be unique within a routing group',
        });
      }
      exitClientIds.add(exit.clientId);

      if (exitPriorities.has(exit.priority)) {
        context.addIssue({
          code: 'custom',
          path: ['exits'],
          message: 'Exit priorities must be unique within a routing group',
        });
      }
      exitPriorities.add(exit.priority);
    }

    for (const clientId of group.memberClientIds) {
      if (exitClientIds.has(clientId)) {
        context.addIssue({
          code: 'custom',
          path: ['memberClientIds'],
          message: 'A routing-group member cannot also be an exit client',
        });
      }
    }

    if (group.enabled) {
      if (group.memberClientIds.length === 0) {
        context.addIssue({
          code: 'custom',
          path: ['memberClientIds'],
          message: 'Enabled routing groups require at least one member',
        });
      }
      if (!group.exits.some((exit) => exit.enabled)) {
        context.addIssue({
          code: 'custom',
          path: ['exits'],
          message: 'Enabled routing groups require an enabled exit candidate',
        });
      }
      if (
        group.routedIpv4Prefixes.length === 0 &&
        !group.destinationCountries?.length
      ) {
        context.addIssue({
          code: 'custom',
          path: ['routedIpv4Prefixes'],
          message: 'Enabled routing groups require at least one IPv4 prefix',
        });
      }
    }

    if (
      group.memberClientIds.length * group.routedIpv4Prefixes.length >
      ROUTING_GROUP_RULE_LIMIT
    ) {
      context.addIssue({
        code: 'custom',
        message: `A routing group may generate at most ${ROUTING_GROUP_RULE_LIMIT} member-prefix rules`,
      });
    }
  });

export const RoutingHealthSettingsSchema = z.object({
  healthCheckIntervalSeconds: z.number().int().min(10).max(3600),
  healthTimeoutSeconds: z.number().int().min(30).max(86400),
  minHoldSeconds: z.number().int().min(0).max(86400),
  failbackDelaySeconds: z.number().int().min(0).max(86400),
});

export const schemaLimits = {
  linuxInterfaceNameMaxBytes: LINUX_INTERFACE_NAME_MAX_BYTES,
  routingSlotMin: ROUTING_SLOT_MIN,
  routingSlotMax: ROUTING_SLOT_MAX,
  routingGroupExitLimit: ROUTING_GROUP_EXIT_LIMIT,
  routingGroupPrefixLimit: ROUTING_GROUP_PREFIX_LIMIT,
  routingGroupMemberLimit: ROUTING_GROUP_MEMBER_LIMIT,
  routingGroupRuleLimit: ROUTING_GROUP_RULE_LIMIT,
  routingGlobalRuleLimit: ROUTING_GLOBAL_RULE_LIMIT,
} as const;
