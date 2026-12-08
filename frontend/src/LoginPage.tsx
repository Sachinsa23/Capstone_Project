import { useState, type FormEvent } from 'react'
import { Activity } from 'lucide-react'
import { useAuth } from './auth'

export default function LoginPage() {
  const { signIn } = useAuth()
  const [busy, setBusy] = useState(false)
  const [showPassword, setShowPassword] = useState(false)
  const [error, setError] = useState('')

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    setBusy(true)
    setError('')
    try {
      await signIn(String(data.get('username') ?? ''), String(data.get('password') ?? ''))
    } catch (reason) {
      setError(reason instanceof TypeError ? 'Unable to reach the API. Please try again.' : reason instanceof Error ? reason.message : 'Unable to sign in.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login-shell">
      <main className="login-card">
        <div className="brand"><span className="brand-icon"><Activity size={21} /></span><span>NetPulse</span></div>
        <h1>Sign in</h1>
        <p className="subtitle">Access your device inventory.</p>
        <form onSubmit={submit}>
          <label htmlFor="login-username">Username</label>
          <input id="login-username" name="username" autoComplete="username" required />
          <label htmlFor="login-password">Password</label>
          <div className="password-field">
            <input id="login-password" name="password" type={showPassword ? 'text' : 'password'} autoComplete="current-password" required />
            <button type="button" onClick={() => setShowPassword((value) => !value)} aria-label={showPassword ? 'Hide password' : 'Show password'}>{showPassword ? 'Hide' : 'Show'}</button>
          </div>
          {error && <p className="form-error" role="alert">{error}</p>}
          <button className="primary-button" type="submit" disabled={busy}>{busy ? 'Signing in...' : 'Sign in'}</button>
        </form>
      </main>
    </div>
  )
}
