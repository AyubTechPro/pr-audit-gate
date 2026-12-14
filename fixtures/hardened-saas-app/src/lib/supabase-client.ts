"use client";

export interface SupabaseBrowserConfig {
  url: string;
  anonKey: string;
}

export function createBrowserSupabaseConfig(): SupabaseBrowserConfig {
  return {
    url: process.env.NEXT_PUBLIC_SUPABASE_URL ?? "",
    anonKey: process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? ""
  };
}
