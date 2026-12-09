# Security Specification & Phase 0 Payload-First TDD

## 1. Data Invariants
1. **Identity Ownership**: Every document in `/lost_items/{itemId}` MUST belong to an authenticated, email-verified user (`request.auth.uid == resource.data.ownerId`), and `ownerId` is immutable after creation.
2. **Initial & Terminal State**: Newly created items MUST start with `status == '보관중'`. Updates can ONLY transition `status` from `'보관중'` to `'반환 완료'`. Once `'반환 완료'`, the record is terminal-locked against further updates.
3. **Strict Schema & Bounds**: Documents MUST contain exact keys `['itemName', 'category', 'foundLocation', 'status', 'ownerId', 'createdAt', 'updatedAt']` with bounded string lengths (`itemName <= 100`, `category <= 50`, `foundLocation <= 120`, `ownerId <= 128`).
4. **Temporal Integrity**: `createdAt` and `updatedAt` MUST match `request.time` on creation; `createdAt` is immutable on update and `updatedAt` MUST match `request.time`.
5. **Query Enforcement**: `allow list` enforces `resource.data.ownerId == request.auth.uid`, preventing unauthenticated or cross-user collection scraping.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unauthenticated Create**: `{ itemName: "우산", category: "생활용품", foundLocation: "로비", status: "보관중", ownerId: "anon" }` with `auth == null` -> **DENIED**.
2. **Unverified Email Create**: Verified flag `email_verified: false` -> **DENIED**.
3. **Identity Spoofing**: `ownerId: "victim_uid"` while `auth.uid == "attacker_uid"` -> **DENIED**.
4. **Shadow / Ghost Field Injection**: Adding `isAdmin: true` or `extraNote: "hack"` -> **DENIED**.
5. **Invalid Initial Status**: Creating an item directly with `status: "반환 완료"` -> **DENIED**.
6. **Client Timestamp Forgery**: Creating with `createdAt: Timestamp(2020-01-01)` instead of `serverTimestamp()` -> **DENIED**.
7. **Oversized Item Name (DoW)**: `itemName` of 101+ characters -> **DENIED**.
8. **Empty Field Injection**: `itemName: ""` or `foundLocation: ""` -> **DENIED**.
9. **ID Poisoning**: Creating `/lost_items/bad$id` or 129-char document ID -> **DENIED**.
10. **Unauthorized Field Mutation**: Updating `itemName` or `ownerId` during status transition -> **DENIED**.
11. **Terminal State Rollback**: Updating `status` from `"반환 완료"` back to `"보관중"` -> **DENIED**.
12. **Blanket List Scraping**: Querying `/lost_items` without `where('ownerId', '==', uid)` -> **DENIED**.

## 3. Red Team Audit Summary
- **Identity Spoofing**: Blocked by `data.ownerId == request.auth.uid` on create and `incoming().ownerId == existing().ownerId` on update.
- **State Shortcutting**: Blocked by `incoming().status == '보관중'` on create and `existing().status == '보관중' && incoming().status == '반환 완료'` on update.
- **Resource Poisoning**: Blocked by `isValidId(itemId)` and explicit `.size()` bounds on every string property.
- **Shadow Update / Value Poisoning**: Blocked by `data.keys().hasAll(...) && data.keys().hasOnly(...)`, `affectedKeys().hasOnly(['status', 'updatedAt'])`, and `isValidLostItem(incoming())` wrapping both `create` and `update`.
