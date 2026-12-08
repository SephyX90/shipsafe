# Workspaces and permissions

Everything in Cadence lives inside a **workspace**. A person can belong to
several workspaces and switch between them from the workspace menu.

A workspace's data is never visible to other workspaces.

## Roles

Each member of a workspace has exactly one role. Roles are ordered:
**Owner > Admin > Member**. A higher role can do everything a lower role can.

### Member

- Read and write project data in their workspace: projects, tasks, comments,
  attachments, time entries, clients and invoices.
- Manage their own profile, password and personal API tokens.

### Admin

Everything a Member can do, plus:

- Invite people, change members' roles (up to Admin) and remove members.
- Create and revoke share links for projects.
- Manage integrations and outgoing webhooks.
- Create and revoke workspace API tokens.
- Manage billing and the workspace plan.
- Change workspace settings.

### Owner

Everything an Admin can do, plus:

- Grant or remove the Owner role.
- Change the role of another Owner.
- Transfer ownership of the workspace.
- Delete the workspace.

Only owners may do the four things above. A workspace always has at least one
owner.

## Invitations

Admins and owners invite people by email. Invited people join with the role
chosen by whoever invited them. Invitations expire after seven days and can be
used once.

## Share links

A share link gives anyone who has it a read-only view of one project: its
name, description and tasks. Share links can be given an expiry date and can be
revoked at any time.

## Billing

Plan prices are set by Cadence and listed on the pricing page. Admins choose a
plan; the price charged always comes from Cadence's plan table.

## Cadence staff

Cadence employees (staff) can open the internal admin console to help
customers, publish announcements and look up accounts. Staff access is granted
by Cadence, never by a workspace.
