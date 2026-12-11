export type Role = 'STUDENT' | 'ISSUER' | 'RECRUITER' | 'SUPER_ADMIN' | 'ADMIN';
export interface AuthUser { id: string; role: Role; email?: string }
export interface Certificate { id: string; ownerId: string; issuerId?: string; createdBy?: string; storageKey: string; sha256: string; signature?: string; status: 'ACTIVE' | 'REVOKED'; createdAt: string; metadata?: Record<string, unknown> }
export type LedgerEventType = 'CERTIFICATE_REGISTERED'|'CERTIFICATE_VERIFIED'|'SIGNATURE_VERIFIED'|'CERTIFICATE_REVOKED'|'CERTIFICATE_REISSUED'|'GENESIS';
export interface LedgerBlock { index: number; blockId: string; transactionId: string; certificateId: string; /** @deprecated compatibility alias; must equal certificateId */ certificateRef: string; fingerprint: string; issuerRef?: string; eventType: LedgerEventType; timestamp: string; previousHash: string; hash: string }
export interface AuditEvent { eventId: string; actorId?: string; action: string; targetId?: string; timestamp: string; outcome: 'SUCCESS' | 'FAILURE'; metadata?: Record<string, unknown> }
