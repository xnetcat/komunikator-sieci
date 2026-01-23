import { useState, useEffect, useRef } from 'react';
import { Search, X, ChevronUp, ChevronDown } from 'lucide-react';
import { useMessageStore } from '@/stores/messageStore';
import { useUserStore } from '@/stores/userStore';
import { cn, formatMessageTime } from '@/lib/utils';

interface SearchInChatProps {
  roomId: string;
  onClose: () => void;
}

export function SearchInChat({ roomId, onClose }: SearchInChatProps) {
  const [query, setQuery] = useState('');
  const [currentIndex, setCurrentIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const { messagesByRoom } = useMessageStore();
  const { users } = useUserStore();

  const messages = messagesByRoom[roomId] || [];

  // Filter messages that match the search query
  const matchedMessages = query.length > 0
    ? messages.filter((m) =>
        m.content?.toLowerCase().includes(query.toLowerCase())
      ).reverse() // Most recent first
    : [];

  // Focus input on mount
  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  // Handle keyboard shortcuts
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      } else if (e.key === 'Enter') {
        if (e.shiftKey) {
          // Previous match
          navigatePrev();
        } else {
          // Next match
          navigateNext();
        }
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose, matchedMessages.length, currentIndex]);

  // Scroll to the current matched message
  useEffect(() => {
    if (matchedMessages.length > 0 && matchedMessages[currentIndex]) {
      const messageId = matchedMessages[currentIndex].id;
      const messageElement = document.querySelector(`[data-message-id="${messageId}"]`);
      if (messageElement) {
        messageElement.scrollIntoView({ behavior: 'smooth', block: 'center' });
        messageElement.classList.add('search-highlight');
        setTimeout(() => {
          messageElement.classList.remove('search-highlight');
        }, 2000);
      }
    }
  }, [currentIndex, matchedMessages]);

  const navigateNext = () => {
    if (matchedMessages.length > 0) {
      setCurrentIndex((prev) => (prev + 1) % matchedMessages.length);
    }
  };

  const navigatePrev = () => {
    if (matchedMessages.length > 0) {
      setCurrentIndex((prev) => (prev - 1 + matchedMessages.length) % matchedMessages.length);
    }
  };

  const currentMessage = matchedMessages[currentIndex];

  return (
    <div className="absolute inset-x-0 top-full z-50 border-b border-border bg-card shadow-lg animate-fade-in">
      <div className="flex items-center gap-2 p-3">
        <Search className="h-4 w-4 text-muted-foreground shrink-0" />
        <input
          ref={inputRef}
          type="text"
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setCurrentIndex(0);
          }}
          placeholder="Search in conversation..."
          className="flex-1 bg-transparent text-sm outline-none placeholder:text-muted-foreground"
        />
        {query && (
          <>
            <span className="text-xs text-muted-foreground">
              {matchedMessages.length > 0
                ? `${currentIndex + 1} of ${matchedMessages.length}`
                : 'No results'}
            </span>
            <div className="flex items-center gap-0.5">
              <button
                onClick={navigatePrev}
                disabled={matchedMessages.length === 0}
                className={cn(
                  'btn-ghost h-7 w-7 rounded',
                  matchedMessages.length === 0 && 'opacity-40 cursor-not-allowed'
                )}
                title="Previous (Shift+Enter)"
              >
                <ChevronUp className="h-4 w-4" />
              </button>
              <button
                onClick={navigateNext}
                disabled={matchedMessages.length === 0}
                className={cn(
                  'btn-ghost h-7 w-7 rounded',
                  matchedMessages.length === 0 && 'opacity-40 cursor-not-allowed'
                )}
                title="Next (Enter)"
              >
                <ChevronDown className="h-4 w-4" />
              </button>
            </div>
          </>
        )}
        <button
          onClick={onClose}
          className="btn-ghost h-7 w-7 rounded"
          title="Close (Esc)"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Preview of current match */}
      {currentMessage && (
        <div className="border-t border-border px-3 py-2 bg-secondary/30">
          <div className="flex items-center gap-2 text-xs text-muted-foreground mb-1">
            <span className="font-medium">
              {users[currentMessage.sender_id]?.display_name ||
                users[currentMessage.sender_id]?.username ||
                'Unknown'}
            </span>
            <span>{formatMessageTime(currentMessage.created_at)}</span>
          </div>
          <p className="text-sm line-clamp-2">
            {highlightText(currentMessage.content || '', query)}
          </p>
        </div>
      )}
    </div>
  );
}

function highlightText(text: string, query: string) {
  if (!query) return text;

  const parts = text.split(new RegExp(`(${escapeRegExp(query)})`, 'gi'));
  return parts.map((part, i) =>
    part.toLowerCase() === query.toLowerCase() ? (
      <mark key={i} className="bg-primary/30 text-foreground rounded px-0.5">
        {part}
      </mark>
    ) : (
      part
    )
  );
}

function escapeRegExp(string: string) {
  return string.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
