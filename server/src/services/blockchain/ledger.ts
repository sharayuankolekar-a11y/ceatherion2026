import { createHash, randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import type { LedgerBlock, LedgerEventType } from '../../types/index.js';
import { env } from '../../config/env.js';
import { supabase } from '../../config/supabase.js';

export interface LedgerTransactionInput {
  certificateId?: string;
  /** Compatibility with the initial API's certificateRef property. */
  certificateRef?: string;
  fingerprint: string;
  issuerRef?: string;
  eventType: Exclude<LedgerEventType, 'GENESIS'>;
  timestamp?: string;
  transactionId?: string;
  blockId?: string;
}
export interface LedgerIntegrityReport { valid: boolean; errors: string[]; checkedBlocks: number; firstInvalidIndex?: number }
export interface LedgerRepository {
  getChain(): Promise<LedgerBlock[]>;
  add(input: LedgerTransactionInput): Promise<LedgerBlock>;
  history(certificateId: string): Promise<LedgerBlock[]>;
  verify(): Promise<LedgerIntegrityReport>;
}

function stable(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(stable);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value as Record<string, unknown>).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([key, item]) => [key, stable(item)]));
  return value;
}
export function canonicalLedgerSerialization(value: unknown): string { return JSON.stringify(stable(value)); }

function blockPayload(block: Omit<LedgerBlock, 'hash'> | LedgerBlock) {
  return {
    index: block.index,
    blockId: block.blockId,
    transactionId: block.transactionId,
    certificateId: block.certificateId,
    certificateRef: block.certificateRef,
    fingerprint: block.fingerprint,
    issuerRef: block.issuerRef ?? null,
    eventType: block.eventType,
    timestamp: block.timestamp,
    previousHash: block.previousHash
  };
}
export function calculateBlockHash(block: Omit<LedgerBlock, 'hash'> | LedgerBlock): string {
  return createHash('sha256').update(canonicalLedgerSerialization(blockPayload(block))).digest('hex');
}

export function createGenesisBlock(timestamp = new Date(0).toISOString()): LedgerBlock {
  timestamp = new Date(timestamp).toISOString();
  const core: Omit<LedgerBlock, 'hash'> = {
    index: 0,
    blockId: '00000000-0000-0000-0000-000000000000',
    transactionId: 'GENESIS',
    certificateId: 'GENESIS',
    certificateRef: 'GENESIS',
    fingerprint: '0'.repeat(64),
    eventType: 'GENESIS',
    timestamp,
    previousHash: '0'.repeat(64)
  };
  return { ...core, hash: calculateBlockHash(core) };
}

export function createLedgerBlock(previous: LedgerBlock, input: LedgerTransactionInput): LedgerBlock {
  const certificateId = input.certificateId ?? input.certificateRef;
  if (!certificateId || certificateId === 'GENESIS') throw new Error('A certificate ID is required for ledger transactions');
  if (!/^[a-f0-9]{64}$/i.test(input.fingerprint)) throw new Error('Ledger fingerprint must be a SHA-256 hex digest');
  if (!['CERTIFICATE_REGISTERED','CERTIFICATE_VERIFIED','SIGNATURE_VERIFIED','CERTIFICATE_REVOKED','CERTIFICATE_REISSUED'].includes(input.eventType)) throw new Error('Unsupported ledger event type');
  const timestamp = input.timestamp === undefined ? new Date().toISOString() : new Date(input.timestamp).toISOString();
  const core: Omit<LedgerBlock, 'hash'> = {
    index: previous.index + 1,
    blockId: input.blockId ?? randomUUID(),
    transactionId: input.transactionId ?? randomUUID(),
    certificateId,
    certificateRef: certificateId,
    fingerprint: input.fingerprint.toLowerCase(),
    ...(input.issuerRef ? { issuerRef: input.issuerRef } : {}),
    eventType: input.eventType,
    timestamp,
    previousHash: previous.hash
  };
  return { ...core, hash: calculateBlockHash(core) };
}

const allowedEvents = new Set<LedgerEventType>(['GENESIS','CERTIFICATE_REGISTERED','CERTIFICATE_VERIFIED','SIGNATURE_VERIFIED','CERTIFICATE_REVOKED','CERTIFICATE_REISSUED']);
export function verifyLedgerIntegrity(chain: LedgerBlock[]): LedgerIntegrityReport {
  const errors: string[] = []; let firstInvalidIndex: number | undefined;
  const fail = (index: number, message: string) => { errors.push(message); firstInvalidIndex ??= index; };
  if (!Array.isArray(chain) || chain.length === 0) return { valid: false, errors: ['Ledger is empty; genesis block is missing'], checkedBlocks: 0, firstInvalidIndex: 0 };
  const genesis = chain[0]!;
  if (genesis.index !== 0 || genesis.blockId !== '00000000-0000-0000-0000-000000000000' || genesis.transactionId !== 'GENESIS' || genesis.certificateId !== 'GENESIS' || genesis.certificateRef !== 'GENESIS' || genesis.fingerprint !== '0'.repeat(64) || genesis.eventType !== 'GENESIS' || genesis.previousHash !== '0'.repeat(64) || genesis.issuerRef !== undefined) fail(0, 'Invalid genesis block fields');
  const blocksSeen = new Set<string>(); const transactionsSeen = new Set<string>();
  for (let i = 0; i < chain.length; i++) {
    const block = chain[i]!;
    const expectedKeys = ['index','blockId','transactionId','certificateId','certificateRef','fingerprint','eventType','timestamp','previousHash','hash', ...(block.issuerRef ? ['issuerRef'] : [])].sort();
    if (Object.keys(block).sort().join('|') !== expectedKeys.join('|')) fail(i, `Invalid transaction record fields at block ${i}`);
    if (block.index !== i) fail(i, `Unexpected block index at position ${i}`);
    if (!Number.isFinite(Date.parse(block.timestamp))) fail(i, `Invalid timestamp at block ${i}`);
    if (i > 0) {
      if (!block.blockId || blocksSeen.has(block.blockId)) fail(i, `Missing or duplicate block ID at block ${i}`);
      if (!block.transactionId || block.transactionId === 'GENESIS' || transactionsSeen.has(block.transactionId)) fail(i, `Missing or duplicate transaction ID at block ${i}`);
      if (!block.certificateId || block.certificateId !== block.certificateRef) fail(i, `Invalid certificate reference at block ${i}`);
      if (!/^[a-f0-9]{64}$/.test(block.fingerprint)) fail(i, `Invalid fingerprint at block ${i}`);
      if (!allowedEvents.has(block.eventType) || block.eventType === 'GENESIS') fail(i, `Invalid event type at block ${i}`);
      if (!Number.isFinite(Date.parse(block.timestamp))) fail(i, `Invalid timestamp at block ${i}`);
      if (block.issuerRef !== undefined && typeof block.issuerRef !== 'string') fail(i, `Invalid issuer reference at block ${i}`);
    }
    if (!/^[a-f0-9]{64}$/.test(block.hash) || block.hash !== calculateBlockHash(block)) fail(i, `Block ${i} hash mismatch`);
    if (i > 0 && block.previousHash !== chain[i - 1]!.hash) fail(i, `Broken previous-hash link at block ${i}`);
    if (block.blockId) blocksSeen.add(block.blockId);
    if (block.transactionId) transactionsSeen.add(block.transactionId);
  }
  return { valid: errors.length === 0, errors, checkedBlocks: chain.length, ...(firstInvalidIndex === undefined ? {} : { firstInvalidIndex }) };
}
export function detectLedgerTampering(chain: LedgerBlock[]): LedgerIntegrityReport { return verifyLedgerIntegrity(chain); }

// Serializes writes across repository instances in this Node process. Atomic file replacement
// protects readers; use a database RPC for coordination between multiple processes/hosts.
const fileLocks = new Map<string, Promise<void>>();
async function withFileLock<T>(file: string, action: () => Promise<T>): Promise<T> {
  const previous = fileLocks.get(file) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>(resolveLock => { release = resolveLock; });
  fileLocks.set(file, previous.then(() => current));
  await previous;
  try { return await action(); } finally { release(); }
}

export class LocalLedgerRepository implements LedgerRepository {
  private file: string;
  constructor(path = './.data/ledger.json') { this.file = resolve(path); }
  private get headFile() { return `${this.file}.head.json`; }
  private async read() {
    try {
      const parsed: unknown = JSON.parse(await readFile(this.file, 'utf8'));
      if (!Array.isArray(parsed)) throw new Error('Local ledger file must contain a block array');
      return parsed as LedgerBlock[];
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
      throw error;
    }
  }
  private async save(chain: LedgerBlock[]) {
    await mkdir(dirname(this.file), { recursive: true });
    await this.atomicWrite(this.file, JSON.stringify(chain, null, 2));
    const head = chain.at(-1)!;
    await this.atomicWrite(this.headFile, JSON.stringify({ blockId: head.blockId, index: head.index, hash: head.hash }));
  }
  private async atomicWrite(path: string, contents: string) { const temporary = `${path}.${randomUUID()}.tmp`; await writeFile(temporary, contents, { flag: 'wx', mode: 0o600 }); await rename(temporary, path); }
  async getChain(): Promise<LedgerBlock[]> {
    return withFileLock(this.file, async () => {
      const chain = await this.read();
      if (chain) return chain;
      try { await readFile(this.headFile, 'utf8'); throw new Error('Ledger data file is missing while its head checkpoint remains; refusing to reset'); }
      catch (error) { if (error instanceof Error && error.message.includes('refusing to reset')) throw error; if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
      const genesis = createGenesisBlock(); await this.save([genesis]); return [genesis];
    });
  }
  async add(input: LedgerTransactionInput): Promise<LedgerBlock> {
    return withFileLock(this.file, async () => {
      const stored = await this.read();
      if (!stored) {
        try { await readFile(this.headFile, 'utf8'); throw new Error('Ledger data file is missing while its head checkpoint remains; refusing append'); }
        catch (error) { if (error instanceof Error && error.message.includes('refusing append')) throw error; if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
      }
      const current = stored ?? [createGenesisBlock()];
      const integrity = verifyLedgerIntegrity(current);
      if (!integrity.valid) throw new Error(`Cannot append to an invalid ledger: ${integrity.errors.join('; ')}`);
      if (stored) {
        try {
          const head = JSON.parse(await readFile(this.headFile, 'utf8')) as { blockId?: string; index?: number; hash?: string };
          const actual = current.at(-1)!;
          if (head.blockId !== actual.blockId || head.index !== actual.index || head.hash !== actual.hash) throw new Error('Persisted ledger head checkpoint mismatch; refusing append');
        } catch (error) { if (error instanceof Error && error.message.includes('checkpoint mismatch')) throw error; throw new Error('Persisted ledger head checkpoint is missing or unreadable; refusing append'); }
      }
      const block = createLedgerBlock(current[current.length - 1]!, input);
      const next = [...current, block]; await this.save(next); return block;
    });
  }
  async history(certificateId: string): Promise<LedgerBlock[]> { return (await this.getChain()).filter(block => block.index > 0 && block.certificateId === certificateId); }
  async verify(): Promise<LedgerIntegrityReport> {
    return withFileLock(this.file, async () => {
      let chain = await this.read();
      if (!chain) {
        try { await readFile(this.headFile, 'utf8'); return { valid: false, errors: ['Ledger data file is missing while its head checkpoint remains'], checkedBlocks: 0, firstInvalidIndex: 0 }; }
        catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
        const genesis = createGenesisBlock(); await this.save([genesis]); chain = [genesis];
      }
      const report = verifyLedgerIntegrity(chain);
      try {
        const head = JSON.parse(await readFile(this.headFile, 'utf8')) as { blockId?: string; index?: number; hash?: string };
        const actual = chain.at(-1);
        if (!actual || head.blockId !== actual.blockId || head.index !== actual.index || head.hash !== actual.hash) {
          return { ...report, valid: false, errors: [...report.errors, 'Persisted ledger head checkpoint mismatch'], firstInvalidIndex: actual?.index ?? 0 };
        }
      } catch (error) {
        return { ...report, valid: false, errors: [...report.errors, (error as NodeJS.ErrnoException).code === 'ENOENT' ? 'Persisted ledger head checkpoint is missing' : 'Persisted ledger head checkpoint is unreadable'], firstInvalidIndex: chain.length - 1 };
      }
      return report;
    });
  }
}

function fromDatabase(row: Record<string, unknown>): LedgerBlock {
  const certificateId = row.certificate_id === null ? 'GENESIS' : String(row.certificate_id);
  const blockId = String(row.id);
  return {
    index: Number(row.block_index), blockId, transactionId: String(row.transaction_id), certificateId, certificateRef: certificateId,
    fingerprint: String(row.fingerprint).trim(), ...(row.issuer_id ? { issuerRef: String(row.issuer_id) } : {}), eventType: String(row.event_type) as LedgerEventType,
    timestamp: new Date(String(row.timestamp)).toISOString(), previousHash: String(row.previous_hash).trim(), hash: String(row.block_hash).trim()
  };
}
function toDatabase(block: LedgerBlock) {
  return { id: block.blockId, block_index: block.index, transaction_id: block.transactionId, certificate_id: block.eventType === 'GENESIS' ? null : block.certificateId, fingerprint: block.fingerprint, issuer_id: block.issuerRef ?? null, event_type: block.eventType, timestamp: block.timestamp, previous_hash: block.previousHash, block_hash: block.hash };
}

/** Supabase writes require append_ledger_block(jsonb), which locks the chain head and inserts atomically. */
export class SupabaseLedgerRepository implements LedgerRepository {
  async getChain(): Promise<LedgerBlock[]> {
    if (!supabase) throw new Error('Supabase ledger mode requires configured credentials');
    const { data, error } = await supabase.from('blockchain_records').select('id,block_index,transaction_id,certificate_id,fingerprint,issuer_id,event_type,timestamp,previous_hash,block_hash').order('block_index', { ascending: true });
    if (error) throw new Error(`Ledger read failed: ${error.message}`);
    const chain = (data ?? []).map(row => fromDatabase(row as unknown as Record<string, unknown>));
    if (chain.length) return chain;
    // Concurrent first reads may race; the unique genesis ID/index make only one insert succeed.
    try { await this.append(createGenesisBlock()); } catch { /* fetch below; only ignore if another caller initialized it */ }
    const { data: initialized, error: readError } = await supabase.from('blockchain_records').select('id,block_index,transaction_id,certificate_id,fingerprint,issuer_id,event_type,timestamp,previous_hash,block_hash').order('block_index', { ascending: true });
    if (readError) throw new Error(`Ledger initialization read failed: ${readError.message}`);
    const result = (initialized ?? []).map(row => fromDatabase(row as unknown as Record<string, unknown>));
    if (!result.length) throw new Error('Supabase ledger could not initialize its genesis block; check append_ledger_block RPC');
    return result;
  }
  private async append(block: LedgerBlock) {
    if (!supabase) throw new Error('Supabase ledger mode requires configured credentials');
    const { error } = await supabase.rpc('append_ledger_block', { p_block: toDatabase(block) });
    if (error) throw new Error(`Atomic ledger append failed: ${error.message}`);
  }
  async add(input: LedgerTransactionInput): Promise<LedgerBlock> {
    if (!supabase) throw new Error('Supabase ledger mode requires configured credentials');
    const stableInput: LedgerTransactionInput = { ...input, blockId: input.blockId ?? randomUUID(), transactionId: input.transactionId ?? randomUUID(), timestamp: input.timestamp ?? new Date().toISOString() };
    for (let attempt = 0; attempt < 4; attempt++) {
      const chain = await this.getChain(); const integrity = verifyLedgerIntegrity(chain);
      if (!integrity.valid) throw new Error(`Cannot append to an invalid ledger: ${integrity.errors.join('; ')}`);
      const alreadyCommitted = chain.find(item => item.transactionId === stableInput.transactionId);
      if (alreadyCommitted) {
        const id = stableInput.certificateId ?? stableInput.certificateRef;
        if (alreadyCommitted.certificateId !== id || alreadyCommitted.fingerprint !== stableInput.fingerprint.toLowerCase() || alreadyCommitted.eventType !== stableInput.eventType || alreadyCommitted.issuerRef !== stableInput.issuerRef) throw new Error('Transaction ID was already used for different ledger contents');
        return alreadyCommitted;
      }
      const block = createLedgerBlock(chain[chain.length - 1]!, stableInput);
      try {
        await this.append(block);
        const confirmed = await this.getChain(); const check = verifyLedgerIntegrity(confirmed);
        if (!check.valid || confirmed[block.index]?.blockId !== block.blockId) throw new Error('Ledger append could not be confirmed in the chain');
        return block;
      } catch (error) {
        if (attempt === 3 || !/head changed|previous hash|duplicate key|unique/i.test(error instanceof Error ? error.message : String(error))) throw error;
      }
    }
    throw new Error('Ledger append retries exhausted');
  }
  async history(certificateId: string) { return (await this.getChain()).filter(block => block.index > 0 && block.certificateId === certificateId); }
  async verify() { return verifyLedgerIntegrity(await this.getChain()); }
}

export const ledgerRepository: LedgerRepository = (env.LEDGER_MODE === 'supabase' || env.NODE_ENV === 'production')
  ? new SupabaseLedgerRepository()
  : new LocalLedgerRepository(env.LOCAL_LEDGER_FILE);

export async function addLedgerTransaction(repository: LedgerRepository, input: LedgerTransactionInput) { return repository.add(input); }
export async function getCertificateHistory(repository: LedgerRepository, certificateId: string) { return repository.history(certificateId); }
