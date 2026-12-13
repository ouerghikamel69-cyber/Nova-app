# NOVA Hub Security Specification (Phase 0 TDD)

## 1. Data Invariants
1. **Owner-Only PII**: A `UserProfile` document under `/users/{userId}` (containing `email`) can only be read or written by the verified owner (`request.auth.uid == userId`).
2. **Share-Token Gated Membership**: A user cannot read or list `/boards/{boardId}/tasks/{taskId}` unless they are an authenticated, email-verified member in `/boards/{boardId}/members/{request.auth.uid}`. Joining a board requires either being the board's `ownerId` or supplying an `inviteToken` matching `boards/{boardId}.shareToken`.
3. **Immutable Ownership & Timestamps**: `ownerId`, `createdBy`, `createdAt`, and `boardId` cannot be mutated after creation. All `createdAt` and `updatedAt` timestamps must equal `request.time`.
4. **No Shadow Fields**: Every `create` validates exact required and allowed keys via `hasAll` and `hasOnly`. Every `update` validates `affectedKeys().hasOnly(...)` per action branch and runs the full `isValid[Entity]` validator.
5. **Bounded Strings & Safe IDs**: All document path IDs (`boardId`, `taskId`, `userId`) match `^[a-zA-Z0-9_\-]+$` and are `<= 128` characters. All strings have explicit min/max bounds.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Shadow Field Injection on User Create**: Adding `isAdmin: true` to `/users/{uid}` -> Must fail `hasOnly`.
2. **Cross-User PII Read**: Authenticated User B attempting `get(/users/{userA})` -> Must fail `isOwner(userId)`.
3. **Spoofed Board Owner**: User A creating `/boards/{boardId}` with `ownerId: "userB"` -> Must fail `incoming().ownerId == request.auth.uid`.
4. **Unauthorized Board Join**: User B creating `/boards/{boardId}/members/{userB}` with wrong `inviteToken` -> Must fail `shareToken == inviteToken`.
5. **Self-Elevation on Join**: User B joining via valid `inviteToken` but setting `role: "owner"` -> Must fail `role == "collaborator"`.
6. **Orphaned Task Creation**: Creating `/boards/nonexistent/tasks/t1` -> Must fail `isBoardMember(boardId)`.
7. **Task Status Hijack**: Setting `status: "archived"` outside `['todo', 'in_progress', 'done']` -> Must fail `isValidTask`.
8. **Immutable Field Mutation**: Collaborator updating `createdBy` or `createdAt` on `/boards/{boardId}/tasks/{taskId}` -> Must fail `affectedKeys().hasOnly(...)` and immutability check.
9. **Client Timestamp Forgery**: Creating a task with `createdAt: "2020-01-01T00:00:00Z"` instead of `request.time` -> Must fail `incoming().createdAt == request.time`.
10. **ID Poisoning**: Creating `/boards/bad$id!with*symbols` -> Must fail `isValidId(boardId)`.
11. **1MB String Exhaustion**: Creating a task with a 2000-character `title` -> Must fail `title.size() <= 140`.
12. **Blanket List Scraping**: User B attempting `list(/boards)` without `where('ownerId', '==', userB)` -> Must fail `resource.data.ownerId == request.auth.uid`.
