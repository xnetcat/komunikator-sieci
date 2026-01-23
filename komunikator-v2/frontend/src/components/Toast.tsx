import { useEffect, useState } from 'react';
import { X, CheckCircle, AlertCircle, Info, AlertTriangle } from 'lucide-react';
import { cn } from '@/lib/utils';

export type ToastType = 'success' | 'error' | 'warning' | 'info';

interface Toast {
  id: string;
  type: ToastType;
  title: string;
  message?: string;
  duration?: number;
}

interface ToastItemProps {
  toast: Toast;
  onDismiss: (id: string) => void;
}

function ToastItem({ toast, onDismiss }: ToastItemProps) {
  useEffect(() => {
    const timer = setTimeout(() => {
      onDismiss(toast.id);
    }, toast.duration || 5000);

    return () => clearTimeout(timer);
  }, [toast.id, toast.duration, onDismiss]);

  const icons = {
    success: CheckCircle,
    error: AlertCircle,
    warning: AlertTriangle,
    info: Info,
  };

  const styles = {
    success: {
      bg: 'bg-green-500/10 border-green-500/20',
      icon: 'text-green-500',
      title: 'text-green-600 dark:text-green-400',
    },
    error: {
      bg: 'bg-red-500/10 border-red-500/20',
      icon: 'text-red-500',
      title: 'text-red-600 dark:text-red-400',
    },
    warning: {
      bg: 'bg-yellow-500/10 border-yellow-500/20',
      icon: 'text-yellow-500',
      title: 'text-yellow-600 dark:text-yellow-400',
    },
    info: {
      bg: 'bg-blue-500/10 border-blue-500/20',
      icon: 'text-blue-500',
      title: 'text-blue-600 dark:text-blue-400',
    },
  };

  const Icon = icons[toast.type];
  const style = styles[toast.type];

  return (
    <div
      className={cn(
        'flex items-start gap-3 p-4 rounded-xl border backdrop-blur-lg shadow-lg',
        'animate-slide-in-right',
        style.bg
      )}
    >
      <Icon className={cn('h-5 w-5 mt-0.5 shrink-0', style.icon)} />
      <div className="flex-1 min-w-0">
        <p className={cn('text-sm font-medium', style.title)}>{toast.title}</p>
        {toast.message && (
          <p className="text-xs text-muted-foreground mt-1">{toast.message}</p>
        )}
      </div>
      <button
        onClick={() => onDismiss(toast.id)}
        className="shrink-0 text-muted-foreground hover:text-foreground transition-colors"
      >
        <X className="h-4 w-4" />
      </button>
    </div>
  );
}

export function ToastContainer() {
  const [toasts, setToasts] = useState<Toast[]>([]);

  useEffect(() => {
    const handleToast = (event: CustomEvent<Toast>) => {
      setToasts((prev) => [...prev, event.detail]);
    };

    window.addEventListener('show-toast' as keyof WindowEventMap, handleToast as EventListener);
    return () => {
      window.removeEventListener('show-toast' as keyof WindowEventMap, handleToast as EventListener);
    };
  }, []);

  const handleDismiss = (id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  };

  if (toasts.length === 0) return null;

  return (
    <div className="fixed top-4 right-4 z-[100] flex flex-col gap-2 max-w-sm w-full">
      {toasts.map((toast) => (
        <ToastItem key={toast.id} toast={toast} onDismiss={handleDismiss} />
      ))}
    </div>
  );
}

// Helper function to show a toast
let toastId = 0;
export function showToast(type: ToastType, title: string, message?: string, duration?: number) {
  const toast: Toast = {
    id: `toast-${++toastId}`,
    type,
    title,
    message,
    duration,
  };

  window.dispatchEvent(new CustomEvent('show-toast', { detail: toast }));
}

// Convenience methods
export const toast = {
  success: (title: string, message?: string) => showToast('success', title, message),
  error: (title: string, message?: string) => showToast('error', title, message),
  warning: (title: string, message?: string) => showToast('warning', title, message),
  info: (title: string, message?: string) => showToast('info', title, message),
};
