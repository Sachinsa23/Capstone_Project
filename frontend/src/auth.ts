import { createContext, useContext } from 'react'
import type { UserProfile } from './api'

type AuthState = { token: string, user: UserProfile }
export type AuthContextValue = {
  auth: AuthState | null
  signIn: (username: string, password: string) => Promise<void>
  signOut: () => void
}

export const AuthContext = createContext<AuthContextValue | null>(null)

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext)
  if (!context) throw new Error('AuthProvider is missing')
  return context
}
