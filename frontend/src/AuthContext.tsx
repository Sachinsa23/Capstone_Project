import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { getProfile, login } from './api'
import { AuthContext, type AuthContextValue } from './auth'

export function AuthProvider({ children }: { children: ReactNode }) {
  const [auth, setAuth] = useState<AuthContextValue['auth']>(null)

  const signIn = useCallback(async (username: string, password: string) => {
    const token = await login(username, password)
    const user = await getProfile(token)
    setAuth({ token, user })
  }, [])
  const signOut = useCallback(() => setAuth(null), [])

  useEffect(() => {
    const expired = (event: Event) => {
      const token = (event as CustomEvent<string>).detail
      setAuth((current) => current?.token === token ? null : current)
    }
    window.addEventListener('netpulse-session-expired', expired)
    return () => window.removeEventListener('netpulse-session-expired', expired)
  }, [])

  return <AuthContext.Provider value={{ auth, signIn, signOut }}>{children}</AuthContext.Provider>
}
