export interface Profile {
  exists: boolean;
  encrypted: boolean;
  path: string;
  unlocked: boolean;
}
export interface RepoStatus {
  address: string;
  head: string | null;
  upstream: string | null;
  origin_verified: boolean;
}
export interface Commit {
  hash: string;
  parent_hash: string | null;
  merge_parents: string[];
  message: string;
  timestamp: number;
  author_pubkey: string;
  files: Record<string, string>;
}
export interface Repository {
  id: string;
  name: string;
  path: string;
  status?: RepoStatus;
  latest?: Commit;
  error?: string;
}
export interface Activity {
  time: number;
  message: string;
  error?: boolean;
}
export interface State {
  csrf: string;
  profile: Profile | null;
  profileError?: string;
  repositories: Repository[];
  node: { running: boolean; repoId?: string };
  activity: Activity[];
  backend: string;
  network: boolean;
  workspace: string;
}
