import { useState, useCallback } from 'react';
import { MessageSquare, Upload } from 'lucide-react';
import { useRoomStore } from '@/stores/roomStore';
import { ChatHeader } from './ChatHeader';
import { MessageList } from './MessageList';
import { MessageInput } from './MessageInput';

interface ChatAreaProps {
  onOpenSidebar?: () => void;
}

export function ChatArea({ onOpenSidebar }: ChatAreaProps) {
  const { currentRoomId } = useRoomStore();
  const [isDragging, setIsDragging] = useState(false);
  const [droppedFiles, setDroppedFiles] = useState<File[]>([]);

  const handleDragEnter = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.dataTransfer.types.includes('Files')) {
      setIsDragging(true);
    }
  }, []);

  const handleDragLeave = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    // Only set dragging to false if leaving the main container
    const rect = e.currentTarget.getBoundingClientRect();
    const x = e.clientX;
    const y = e.clientY;
    if (x < rect.left || x > rect.right || y < rect.top || y > rect.bottom) {
      setIsDragging(false);
    }
  }, []);

  const handleDragOver = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
  }, []);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);

    const files = Array.from(e.dataTransfer.files);
    if (files.length > 0) {
      setDroppedFiles(files);
    }
  }, []);

  const clearDroppedFiles = useCallback(() => {
    setDroppedFiles([]);
  }, []);

  if (!currentRoomId) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center px-6">
        <div className="animate-slide-up text-center max-w-xs">
          <div className="mx-auto mb-6 flex h-16 w-16 items-center justify-center rounded-2xl bg-secondary">
            <MessageSquare className="h-7 w-7 text-muted-foreground" />
          </div>

          <h2 className="font-display text-xl mb-2">
            No conversation selected
          </h2>
          <p className="text-sm text-muted-foreground leading-relaxed">
            Choose a chat from the sidebar to start messaging
          </p>

          {onOpenSidebar && (
            <button
              onClick={onOpenSidebar}
              className="lg:hidden mt-6 btn btn-primary px-5 py-2.5"
            >
              Browse Chats
            </button>
          )}
        </div>
      </div>
    );
  }

  return (
    <div
      className="flex flex-1 flex-col overflow-hidden relative"
      onDragEnter={handleDragEnter}
      onDragLeave={handleDragLeave}
      onDragOver={handleDragOver}
      onDrop={handleDrop}
    >
      <ChatHeader />
      <MessageList />
      <MessageInput droppedFiles={droppedFiles} onDroppedFilesProcessed={clearDroppedFiles} />

      {/* Drop overlay */}
      {isDragging && (
        <div className="absolute inset-0 z-50 flex items-center justify-center bg-background/90 backdrop-blur-sm animate-fade-in">
          <div className="flex flex-col items-center gap-4 p-8 rounded-2xl border-2 border-dashed border-primary bg-primary/5">
            <div className="flex h-16 w-16 items-center justify-center rounded-full bg-primary/10">
              <Upload className="h-8 w-8 text-primary" />
            </div>
            <div className="text-center">
              <p className="text-lg font-medium">Drop files here</p>
              <p className="text-sm text-muted-foreground">to send them in this chat</p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
