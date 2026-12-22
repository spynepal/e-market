# ElectroMart Nepal — Firestore Security Specification

## 1. Data Invariants
1. **Default Deny**: Every unmatched path is denied read and write access.
2. **Verified Identity**: Write operations for authenticated users require `request.auth.token.email_verified == true`.
3. **Admin Privilege Separation**: Only the bootstrapped verified admin email or a document in `/admins/{uid}` grants admin rights. Users can never create or update their own `role` to `'admin'`.
4. **PII Isolation**: User profiles (`/users/{userId}`), orders (`/orders/{orderId}`), newsletter emails (`/newsletter/{subscriberId}`), and inquiries (`/inquiries/{inquiryId}`) are never publicly readable or listable.
5. **Payment Integrity**: Customers creating an order must set `paymentStatus == 'Pending'` and `orderStatus == 'Pending'`. Only admins can verify payment or advance order status.
6. **Temporal Integrity**: `createdAt` and `updatedAt` fields must equal `request.time`.
7. **Immutable Audit Trail**: `/auditLogs/{logId}` entries can only be created by admins and never updated or deleted.

## 2. Adversarial Test Payloads ("Dirty Dozen")
1. **Self-assigned admin role on user create**: `{ uid: "u1", role: "admin", ... }` -> DENIED
2. **Role escalation on user update**: `{ role: "admin" }` -> DENIED
3. **Shadow field injection on order create**: `{ ...validOrder, isPaid: true }` -> DENIED
4. **Forged Paid order on create**: `{ ...validOrder, paymentStatus: "Paid" }` -> DENIED
5. **Forged order ownerId**: `{ ...validOrder, userId: "other-uid" }` -> DENIED
6. **Reading another user's order**: `get /orders/otherOrder` as non-admin -> DENIED
7. **Blanket listing orders without userId filter**: `list /orders` as customer -> DENIED
8. **Modifying Delivered order as customer**: `update /orders/deliveredOrder` -> DENIED
9. **Spoofed admin email with `email_verified: false`**: `write /products/p1` -> DENIED
10. **Reading newsletter subscribers as customer**: `list /newsletter` -> DENIED
11. **ID poisoning with 200-char document ID**: `create /products/<200-chars>` -> DENIED
12. **Client-forged past timestamp**: `{ ...validReview, createdAt: "2020-01-01" }` -> DENIED
