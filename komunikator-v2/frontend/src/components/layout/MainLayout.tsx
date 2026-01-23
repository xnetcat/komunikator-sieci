import { useState, useEffect } from 'react';
import { Menu, X } from 'lucide-react';
import { Sidebar } from './Sidebar';
import { ChatArea } from '../chat/ChatArea';
import { IncomingCallModal, ActiveCallView } from '../call';
import { useRoomStore } from '@/stores/roomStore';
import { cn } from '@/lib/utils';

interface MainLayoutProps {
  onOpenSettings?: () => void;
}

export function MainLayout({ onOpenSettings }: MainLayoutProps) {
  const [isMobileSidebarOpen, setIsMobileSidebarOpen] = useState(false);
  const { currentRoomId } = useRoomStore();

  // Close mobile sidebar when a room is selected
  useEffect(() => {
    if (currentRoomId) {
      setIsMobileSidebarOpen(false);
    }
  }, [currentRoomId]);

  // Close mobile sidebar on escape key
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setIsMobileSidebarOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  // Prevent body scroll when mobile sidebar is open
  useEffect(() => {
    if (isMobileSidebarOpen) {
      document.body.style.overflow = 'hidden';
    } else {
      document.body.style.overflow = '';
    }
    return () => {
      document.body.style.overflow = '';
    };
  }, [isMobileSidebarOpen]);

  return (
    <div className="flex h-screen h-[100dvh] bg-background overflow-hidden">
      {/* Mobile header */}
      <div className="lg:hidden fixed top-0 left-0 right-0 z-40 flex h-14 items-center justify-between border-b border-border bg-background px-4">
        <button
          onClick={() => setIsMobileSidebarOpen(true)}
          className="btn-ghost h-10 w-10 rounded-lg"
          aria-label="Open menu"
        >
          <Menu className="h-5 w-5" />
        </button>
        <span className="font-display text-base">Komunikator</span>
        <div className="w-10" />
      </div>

      {/* Mobile sidebar overlay */}
      {isMobileSidebarOpen && (
        <div
          className="lg:hidden fixed inset-0 z-50 bg-foreground/20 animate-fade-in"
          onClick={() => setIsMobileSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <div
        className={cn(
          'fixed lg:relative z-50 lg:z-auto h-full',
          'ink-transition-slow lg:transform-none',
          isMobileSidebarOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        )}
      >
        {/* Mobile close button */}
        <button
          onClick={() => setIsMobileSidebarOpen(false)}
          className={cn(
            'lg:hidden absolute top-3 right-3 z-10',
            'btn-ghost h-8 w-8 rounded-lg',
            !isMobileSidebarOpen && 'hidden'
          )}
          aria-label="Close menu"
        >
          <X className="h-4 w-4" />
        </button>
        <Sidebar onOpenSettings={onOpenSettings} />
      </div>

      {/* Main content area */}
      <main className={cn(
        'flex-1 flex flex-col min-w-0 bg-background',
        'pt-14 lg:pt-0'
      )}>
        <ChatArea onOpenSidebar={() => setIsMobileSidebarOpen(true)} />
      </main>

      {/* Call overlays */}
      <IncomingCallModal />
      <ActiveCallView />
    </div>
  );
}
