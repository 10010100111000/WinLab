import { z } from 'zod';

// A complete snapshot replaces the previous lists, including when the last member leaves.
const members = z.array(z.object({
  sid: z.string().max(128).regex(/^S-1-5-21-(?:\d+-){3}\d+$/i),
  name: z.string().min(1).max(1024)
}).strict());

export const LocalGroupMembershipSchema = z.object({
  'S-1-5-32-544': members,
  'S-1-5-32-555': members
}).strict();

export type LocalGroupMembership = z.infer<typeof LocalGroupMembershipSchema>;
