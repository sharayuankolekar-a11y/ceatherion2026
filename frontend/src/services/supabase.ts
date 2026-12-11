import { createClient, type Session, type SupabaseClient, type User } from '@supabase/supabase-js';

const supabaseUrl = (import.meta.env.VITE_SUPABASE_URL as string | undefined)?.trim() || '';
const supabaseAnonKey = (import.meta.env.VITE_SUPABASE_ANON_KEY as string | undefined)?.trim() || '';

export const supabaseFrontendConfigured = Boolean(supabaseUrl && supabaseAnonKey);

export const supabaseClient: SupabaseClient | null = supabaseFrontendConfigured
  ? createClient(supabaseUrl, supabaseAnonKey, {
      auth: {
        persistSession: true,
        autoRefreshToken: true,
      },
    })
  : null;

export type PortalRole = 'STUDENT' | 'RECRUITER' | 'ISSUER';

export async function getSupabaseSession(): Promise<Session | null> {
  if (!supabaseClient) return null;
  const { data } = await supabaseClient.auth.getSession();
  return data.session ?? null;
}

export async function getAccessToken(): Promise<string | null> {
  const session = await getSupabaseSession();
  return session?.access_token ?? null;
}

export async function signInUser(email: string, password: string): Promise<{ user: User; session: Session }> {
  if (!supabaseClient) {
    throw new Error('Supabase Auth is not configured in this frontend build (VITE_SUPABASE_URL / VITE_SUPABASE_ANON_KEY).');
  }
  const { data, error } = await supabaseClient.auth.signInWithPassword({ email, password });
  if (error || !data.user || !data.session) {
    throw new Error(error?.message || 'Sign in failed');
  }
  return { user: data.user, session: data.session };
}

export async function signUpUser(
  email: string,
  password: string,
  role: PortalRole
): Promise<{ user: User | null; session: Session | null; confirmationRequired: boolean }> {
  if (!supabaseClient) {
    throw new Error('Supabase Auth is not configured in this frontend build (VITE_SUPABASE_URL / VITE_SUPABASE_ANON_KEY).');
  }
  const { data, error } = await supabaseClient.auth.signUp({
    email,
    password,
    options: {
      data: { role },
    },
  });
  if (error) {
    throw new Error(error.message || 'Registration failed');
  }
  return {
    user: data.user,
    session: data.session,
    confirmationRequired: !data.session,
  };
}

export async function signOutUser(): Promise<void> {
  if (!supabaseClient) return;
  await supabaseClient.auth.signOut();
}
