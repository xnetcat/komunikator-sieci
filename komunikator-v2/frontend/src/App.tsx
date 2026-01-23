import { useEffect, useState } from 'react';
import { MessageSquare } from 'lucide-react';
import { useAuthStore } from '@/stores/authStore';
import { useSettingsStore } from '@/stores/settingsStore';
import { useWebSocket } from '@/hooks/useWebSocket';
import { MainLayout } from '@/components/layout/MainLayout';
import { LoginPage } from '@/components/auth/LoginPage';
import { RegisterPage } from '@/components/auth/RegisterPage';
import { SettingsPage } from '@/components/settings';
import { ErrorBoundary } from '@/components/ErrorBoundary';
import { ConnectionStatus } from '@/components/ConnectionStatus';
import { ToastContainer } from '@/components/Toast';

function App() {
  const { user, token, isLoading, checkAuth } = useAuthStore();
  const { accentColor } = useSettingsStore();
  const [authView, setAuthView] = useState<'login' | 'register'>('login');
  const [showSettings, setShowSettings] = useState(false);

  // Apply accent color
  useEffect(() => {
    document.documentElement.setAttribute('data-accent', accentColor);
  }, [accentColor]);

  // Initialize dark mode from system preference or localStorage
  useEffect(() => {
    const savedTheme = localStorage.getItem('theme');
    const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;

    if (savedTheme === 'dark' || (!savedTheme && prefersDark)) {
      document.documentElement.classList.add('dark');
    } else {
      document.documentElement.classList.remove('dark');
    }

    const mediaQuery = window.matchMedia('(prefers-color-scheme: dark)');
    const handleChange = (e: MediaQueryListEvent) => {
      if (!localStorage.getItem('theme')) {
        if (e.matches) {
          document.documentElement.classList.add('dark');
        } else {
          document.documentElement.classList.remove('dark');
        }
      }
    };

    mediaQuery.addEventListener('change', handleChange);
    return () => mediaQuery.removeEventListener('change', handleChange);
  }, []);

  // Initialize WebSocket handlers
  useWebSocket();

  // Check auth on mount
  useEffect(() => {
    if (token && !user) {
      checkAuth();
    }
  }, [token, user, checkAuth]);

  // Show loading while checking auth
  if (token && isLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background">
        <div className="text-center animate-fade-in">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-xl bg-foreground">
            <MessageSquare className="h-6 w-6 text-background" />
          </div>
          <div className="flex items-center justify-center gap-1">
            <span className="h-1.5 w-1.5 rounded-full bg-foreground/60 animate-pulse" />
            <span className="h-1.5 w-1.5 rounded-full bg-foreground/60 animate-pulse" style={{ animationDelay: '150ms' }} />
            <span className="h-1.5 w-1.5 rounded-full bg-foreground/60 animate-pulse" style={{ animationDelay: '300ms' }} />
          </div>
        </div>
      </div>
    );
  }

  // Show auth pages if not logged in
  if (!user) {
    if (authView === 'register') {
      return <RegisterPage onSwitchToLogin={() => setAuthView('login')} />;
    }
    return <LoginPage onSwitchToRegister={() => setAuthView('register')} />;
  }

  // Show main app
  return (
    <ErrorBoundary>
      <MainLayout onOpenSettings={() => setShowSettings(true)} />
      <ConnectionStatus />
      <ToastContainer />
      {showSettings && <SettingsPage onClose={() => setShowSettings(false)} />}
    </ErrorBoundary>
  );
}

export default App;
