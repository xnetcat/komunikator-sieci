import React, { useState, useMemo } from 'react';
import { Eye, EyeOff, ArrowRight, MessageCircle, Check, X } from 'lucide-react';
import { useAuthStore } from '@/stores/authStore';
import { cn } from '@/lib/utils';

interface RegisterPageProps {
  onSwitchToLogin: () => void;
}

export function RegisterPage({ onSwitchToLogin }: RegisterPageProps) {
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const { register, isLoading, error, clearError } = useAuthStore();

  const passwordRequirements = useMemo(() => {
    return [
      { label: 'At least 8 characters', met: password.length >= 8 },
      { label: 'Contains a number', met: /\d/.test(password) },
      { label: 'Contains a letter', met: /[a-zA-Z]/.test(password) },
    ];
  }, [password]);

  const passwordsMatch = password === confirmPassword && confirmPassword.length > 0;
  const allRequirementsMet = passwordRequirements.every(r => r.met);
  const canSubmit = username.length >= 3 && allRequirementsMet && passwordsMatch;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!canSubmit) return;
    clearError();
    await register(username, password, displayName || undefined);
  };

  return (
    <div className="flex min-h-screen">
      {/* Left side - Branding */}
      <div className="hidden lg:flex lg:w-1/2 bg-foreground items-center justify-center p-12">
        <div className="max-w-md animate-fade-in">
          <div className="flex items-center gap-3 mb-8">
            <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-primary">
              <MessageCircle className="h-6 w-6 text-primary-foreground" />
            </div>
            <span className="font-display text-2xl text-background">Komunikator</span>
          </div>
          <h2 className="text-4xl font-display text-background mb-4 leading-tight">
            Start messaging<br />with confidence.
          </h2>
          <p className="text-muted-foreground text-lg">
            Your conversations are protected with end-to-end encryption. No one can read your messages.
          </p>
        </div>
      </div>

      {/* Right side - Form */}
      <div className="flex-1 flex items-center justify-center p-6 sm:p-12">
        <div className="w-full max-w-sm animate-slide-up">
          {/* Mobile logo */}
          <div className="lg:hidden flex items-center gap-3 mb-10">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-foreground">
              <MessageCircle className="h-5 w-5 text-background" />
            </div>
            <span className="font-display text-xl">Komunikator</span>
          </div>

          <div className="mb-8">
            <h1 className="font-display text-2xl mb-2">Create account</h1>
            <p className="text-muted-foreground">
              Get started with secure messaging
            </p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            {error && (
              <div className="animate-scale-in rounded-lg bg-destructive/10 border border-destructive/20 p-3 text-sm text-destructive">
                {error}
              </div>
            )}

            <div className="space-y-1.5">
              <label htmlFor="username" className="block text-sm font-medium">
                Username <span className="text-destructive">*</span>
              </label>
              <input
                id="username"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value.toLowerCase().replace(/[^a-z0-9_]/g, ''))}
                placeholder="Choose a username"
                required
                autoComplete="username"
                className={cn(
                  'w-full rounded-lg border bg-background px-3.5 py-2.5 text-sm',
                  'placeholder:text-muted-foreground/50',
                  'ink-transition input-focus',
                  'hover:border-muted-foreground/30'
                )}
              />
              {username.length > 0 && username.length < 3 && (
                <p className="text-xs text-muted-foreground">At least 3 characters</p>
              )}
            </div>

            <div className="space-y-1.5">
              <label htmlFor="displayName" className="block text-sm font-medium">
                Display name <span className="text-muted-foreground text-xs">(optional)</span>
              </label>
              <input
                id="displayName"
                type="text"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="How others will see you"
                autoComplete="name"
                className={cn(
                  'w-full rounded-lg border bg-background px-3.5 py-2.5 text-sm',
                  'placeholder:text-muted-foreground/50',
                  'ink-transition input-focus',
                  'hover:border-muted-foreground/30'
                )}
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="password" className="block text-sm font-medium">
                Password <span className="text-destructive">*</span>
              </label>
              <div className="relative">
                <input
                  id="password"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Create a password"
                  required
                  autoComplete="new-password"
                  className={cn(
                    'w-full rounded-lg border bg-background px-3.5 py-2.5 pr-10 text-sm',
                    'placeholder:text-muted-foreground/50',
                    'ink-transition input-focus',
                    'hover:border-muted-foreground/30'
                  )}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground ink-transition"
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
              {password.length > 0 && (
                <div className="mt-2 space-y-1">
                  {passwordRequirements.map((req, i) => (
                    <div key={i} className="flex items-center gap-2 text-xs">
                      {req.met ? (
                        <Check className="h-3 w-3 text-success" />
                      ) : (
                        <X className="h-3 w-3 text-muted-foreground" />
                      )}
                      <span className={req.met ? 'text-success' : 'text-muted-foreground'}>
                        {req.label}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="space-y-1.5">
              <label htmlFor="confirmPassword" className="block text-sm font-medium">
                Confirm password <span className="text-destructive">*</span>
              </label>
              <input
                id="confirmPassword"
                type={showPassword ? 'text' : 'password'}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Confirm your password"
                required
                autoComplete="new-password"
                className={cn(
                  'w-full rounded-lg border bg-background px-3.5 py-2.5 text-sm',
                  'placeholder:text-muted-foreground/50',
                  'ink-transition input-focus',
                  'hover:border-muted-foreground/30',
                  confirmPassword.length > 0 && !passwordsMatch && 'border-destructive'
                )}
              />
              {confirmPassword.length > 0 && !passwordsMatch && (
                <p className="text-xs text-destructive">Passwords do not match</p>
              )}
            </div>

            <button
              type="submit"
              disabled={isLoading || !canSubmit}
              className={cn(
                'w-full flex items-center justify-center gap-2 rounded-lg px-4 py-2.5 text-sm font-medium mt-6',
                'bg-foreground text-background',
                'ink-transition hover:opacity-90 btn-press',
                'disabled:opacity-50 disabled:cursor-not-allowed'
              )}
            >
              {isLoading ? (
                <>
                  <svg className="h-4 w-4 animate-spin" viewBox="0 0 24 24" fill="none">
                    <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
                    <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z" />
                  </svg>
                  Creating account...
                </>
              ) : (
                <>
                  Create account
                  <ArrowRight className="h-4 w-4" />
                </>
              )}
            </button>
          </form>

          <div className="mt-6 text-center text-sm text-muted-foreground">
            Already have an account?{' '}
            <button
              type="button"
              onClick={onSwitchToLogin}
              className="font-medium text-foreground hover:text-primary ink-transition"
            >
              Sign in
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
