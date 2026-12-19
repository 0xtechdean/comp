import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { schemaCandidatesInDbRoot } from '../../customPrismaExtension';

const firstExisting = (dbRoot: string) =>
  schemaCandidatesInDbRoot(dbRoot).find((p) => existsSync(p));

describe('schemaCandidatesInDbRoot', () => {
  let dbRoot: string;

  beforeEach(() => {
    dbRoot = mkdtempSync(join(tmpdir(), 'trycompai-db-'));
  });

  afterEach(() => {
    rmSync(dbRoot, { recursive: true, force: true });
  });

  const writeSource = () => {
    mkdirSync(join(dbRoot, 'prisma', 'schema'), { recursive: true });
    writeFileSync(
      join(dbRoot, 'prisma', 'schema', 'schema.prisma'),
      'generator client {}\n',
    );
  };

  const writeDist = () => {
    mkdirSync(join(dbRoot, 'dist'), { recursive: true });
    writeFileSync(
      join(dbRoot, 'dist', 'schema.prisma'),
      '// stale flattened copy\n',
    );
  };

  it('puts the multi-file source schema before the flattened dist copy', () => {
    expect(schemaCandidatesInDbRoot('/db')).toEqual([
      join('/db', 'prisma', 'schema', 'schema.prisma'),
      join('/db', 'dist', 'schema.prisma'),
    ]);
  });

  it('picks the source schema in a workspace even when a dist copy exists', () => {
    writeDist();
    writeSource();
    expect(firstExisting(dbRoot)).toBe(
      join(dbRoot, 'prisma', 'schema', 'schema.prisma'),
    );
  });

  it('falls back to dist for an installed package that ships only dist', () => {
    writeDist();
    expect(firstExisting(dbRoot)).toBe(join(dbRoot, 'dist', 'schema.prisma'));
  });
});
