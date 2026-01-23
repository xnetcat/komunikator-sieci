import { useState, useRef, useCallback, useEffect } from 'react';
import { Send, Paperclip, Mic, Smile, Image, X, Loader2 } from 'lucide-react';
import { useMessageStore } from '@/stores/messageStore';
import { useRoomStore } from '@/stores/roomStore';
import { api } from '@/services/api';
import { cn, formatFileSize } from '@/lib/utils';
import { VoiceRecorder } from '../media/VoiceRecorder';

const QUICK_EMOJIS = ['👍', '❤️', '😂', '😮', '😢', '🎉', '🔥', '✨'];

interface PendingAttachment {
  file: File;
  preview?: string;
  progress: number;
  error?: string;
  attachment?: { id: string; filename: string; mime_type: string };
}

interface MessageInputProps {
  droppedFiles?: File[];
  onDroppedFilesProcessed?: () => void;
}

export function MessageInput({ droppedFiles, onDroppedFilesProcessed }: MessageInputProps) {
  const [message, setMessage] = useState('');
  const [isTyping, setIsTyping] = useState(false);
  const [showEmojis, setShowEmojis] = useState(false);
  const [isFocused, setIsFocused] = useState(false);
  const [isRecording, setIsRecording] = useState(false);
  const [pendingAttachments, setPendingAttachments] = useState<PendingAttachment[]>([]);
  const [isUploading, setIsUploading] = useState(false);

  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const typingTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const imageInputRef = useRef<HTMLInputElement>(null);

  const { currentRoomId } = useRoomStore();
  const { sendMessage, startTyping, stopTyping } = useMessageStore();

  // Handle dropped files from parent component
  useEffect(() => {
    if (droppedFiles && droppedFiles.length > 0 && currentRoomId) {
      // Create a FileList from the dropped files
      const processDroppedFiles = async () => {
        setIsUploading(true);
        try {
          await Promise.all(droppedFiles.map(uploadFile));
        } catch {
          // Individual errors are handled in uploadFile
        } finally {
          setIsUploading(false);
        }
      };
      processDroppedFiles();
      onDroppedFilesProcessed?.();
    }
  }, [droppedFiles, currentRoomId, onDroppedFilesProcessed]);

  const handleTyping = useCallback(() => {
    if (!currentRoomId) return;

    if (!isTyping) {
      setIsTyping(true);
      startTyping(currentRoomId);
    }

    if (typingTimeoutRef.current) {
      clearTimeout(typingTimeoutRef.current);
    }

    typingTimeoutRef.current = setTimeout(() => {
      setIsTyping(false);
      stopTyping(currentRoomId);
    }, 2000);
  }, [currentRoomId, isTyping, startTyping, stopTyping]);

  const uploadFile = async (file: File): Promise<PendingAttachment> => {
    const pending: PendingAttachment = {
      file,
      progress: 0,
      preview: file.type.startsWith('image/') ? URL.createObjectURL(file) : undefined,
    };

    setPendingAttachments(prev => [...prev, pending]);

    try {
      const result = await api.uploadFile(file, currentRoomId!, (progress) => {
        setPendingAttachments(prev =>
          prev.map(p => p.file === file ? { ...p, progress } : p)
        );
      });

      if (result.success && result.attachment) {
        const updated = {
          ...pending,
          progress: 100,
          attachment: {
            id: result.attachment.id,
            filename: result.attachment.filename,
            mime_type: result.attachment.mime_type,
          },
        };
        setPendingAttachments(prev =>
          prev.map(p => p.file === file ? updated : p)
        );
        return updated;
      } else {
        throw new Error(result.error || 'Upload failed');
      }
    } catch (error) {
      const errorMsg = error instanceof Error ? error.message : 'Upload failed';
      setPendingAttachments(prev =>
        prev.map(p => p.file === file ? { ...p, error: errorMsg } : p)
      );
      throw error;
    }
  };

  const handleFileSelect = async (files: FileList | null) => {
    if (!files || !currentRoomId) return;

    setIsUploading(true);
    try {
      await Promise.all(Array.from(files).map(uploadFile));
    } catch {
      // Individual errors are handled in uploadFile
    } finally {
      setIsUploading(false);
    }
  };

  const removeAttachment = (file: File) => {
    setPendingAttachments(prev => {
      const attachment = prev.find(p => p.file === file);
      if (attachment?.preview) {
        URL.revokeObjectURL(attachment.preview);
      }
      return prev.filter(p => p.file !== file);
    });
  };

  const handleSend = useCallback(async () => {
    if (!currentRoomId) return;

    const hasText = message.trim().length > 0;
    const uploadedAttachments = pendingAttachments
      .filter(p => p.attachment)
      .map(p => ({
        file_id: p.attachment!.id,
        filename: p.attachment!.filename,
        mime_type: p.attachment!.mime_type,
      }));
    const hasAttachments = uploadedAttachments.length > 0;

    if (!hasText && !hasAttachments) return;

    // Revoke object URLs for image previews
    pendingAttachments.forEach(p => {
      if (p.preview) URL.revokeObjectURL(p.preview);
    });

    sendMessage(
      currentRoomId,
      message.trim() || (hasAttachments ? '📎' : ''),
      undefined,
      uploadedAttachments
    );

    setMessage('');
    setPendingAttachments([]);
    setIsTyping(false);
    setShowEmojis(false);

    if (typingTimeoutRef.current) {
      clearTimeout(typingTimeoutRef.current);
    }

    if (textareaRef.current) {
      textareaRef.current.style.height = 'auto';
    }

    textareaRef.current?.focus();
  }, [message, currentRoomId, sendMessage, pendingAttachments]);

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSend();
    }
  };

  const handleChange = (e: React.ChangeEvent<HTMLTextAreaElement>) => {
    setMessage(e.target.value);
    handleTyping();

    const textarea = e.target;
    textarea.style.height = 'auto';
    textarea.style.height = `${Math.min(textarea.scrollHeight, 120)}px`;
  };

  const insertEmoji = (emoji: string) => {
    setMessage(prev => prev + emoji);
    textareaRef.current?.focus();
  };

  const handleVoiceSend = async (audioBlob: Blob, duration: number, waveform: number[]) => {
    if (!currentRoomId) return;

    try {
      await api.uploadVoiceMessage(audioBlob, currentRoomId, duration, waveform);
      setIsRecording(false);
    } catch (e) {
      console.error('Failed to send voice message:', e);
    }
  };

  if (!currentRoomId) return null;

  if (isRecording) {
    return (
      <div className="border-t border-border bg-background p-4">
        <VoiceRecorder
          onSend={handleVoiceSend}
          onCancel={() => setIsRecording(false)}
        />
      </div>
    );
  }

  const canSend = message.trim() || pendingAttachments.some(p => p.attachment);

  return (
    <div className="border-t border-border bg-background p-4">
      {/* Hidden file inputs */}
      <input
        ref={fileInputRef}
        type="file"
        multiple
        className="hidden"
        onChange={(e) => handleFileSelect(e.target.files)}
      />
      <input
        ref={imageInputRef}
        type="file"
        multiple
        accept="image/*,video/*"
        className="hidden"
        onChange={(e) => handleFileSelect(e.target.files)}
      />

      {/* Pending attachments */}
      {pendingAttachments.length > 0 && (
        <div className="mb-3 flex flex-wrap gap-2">
          {pendingAttachments.map((pa, index) => (
            <div
              key={`${pa.file.name}-${index}`}
              className={cn(
                'relative flex items-center gap-2 rounded-lg border p-2 pr-8',
                pa.error ? 'border-destructive/50 bg-destructive/5' : 'border-border bg-secondary/50'
              )}
            >
              {pa.preview ? (
                <img src={pa.preview} alt="" className="h-10 w-10 rounded object-cover" />
              ) : (
                <div className="flex h-10 w-10 items-center justify-center rounded bg-secondary">
                  <Paperclip className="h-4 w-4 text-muted-foreground" />
                </div>
              )}
              <div className="min-w-0 max-w-[120px]">
                <p className="text-xs font-medium truncate">{pa.file.name}</p>
                <p className="text-[10px] text-muted-foreground">
                  {pa.error || (pa.progress < 100 ? `${Math.round(pa.progress)}%` : formatFileSize(pa.file.size))}
                </p>
              </div>
              <button
                onClick={() => removeAttachment(pa.file)}
                className="absolute right-1 top-1 p-1 rounded text-muted-foreground hover:text-foreground hover:bg-muted ink-transition"
              >
                <X className="h-3 w-3" />
              </button>
              {pa.progress < 100 && !pa.error && (
                <div className="absolute bottom-0 left-0 right-0 h-0.5 bg-muted overflow-hidden rounded-b-lg">
                  <div
                    className="h-full bg-primary ink-transition"
                    style={{ width: `${pa.progress}%` }}
                  />
                </div>
              )}
            </div>
          ))}
        </div>
      )}

      {/* Emoji picker */}
      {showEmojis && (
        <div className="absolute bottom-full left-4 right-4 mb-2 animate-scale-in">
          <div className="rounded-lg border border-border bg-card p-3 elevation-2">
            <div className="flex items-center justify-between mb-2">
              <span className="text-xs font-medium text-muted-foreground">Quick reactions</span>
              <button
                onClick={() => setShowEmojis(false)}
                className="text-muted-foreground hover:text-foreground ink-transition"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="flex gap-1">
              {QUICK_EMOJIS.map(emoji => (
                <button
                  key={emoji}
                  onClick={() => insertEmoji(emoji)}
                  className="flex h-9 w-9 items-center justify-center rounded-lg text-lg ink-transition hover:bg-secondary"
                >
                  {emoji}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      <div className={cn(
        'flex items-end gap-2 rounded-xl border bg-card p-2 ink-transition',
        isFocused ? 'border-primary ring-2 ring-primary/10' : 'border-border'
      )}>
        {/* Attachment buttons */}
        <div className="flex shrink-0">
          <button
            onClick={() => fileInputRef.current?.click()}
            disabled={isUploading}
            className="btn-ghost h-9 w-9 rounded-lg disabled:opacity-50 btn-press"
            title="Attach file"
          >
            {isUploading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Paperclip className="h-4 w-4" />}
          </button>
          <button
            onClick={() => imageInputRef.current?.click()}
            disabled={isUploading}
            className="btn-ghost h-9 w-9 rounded-lg disabled:opacity-50 btn-press"
            title="Send image"
          >
            <Image className="h-4 w-4" />
          </button>
        </div>

        {/* Text input */}
        <div className="flex-1 min-w-0">
          <textarea
            ref={textareaRef}
            value={message}
            onChange={handleChange}
            onKeyDown={handleKeyDown}
            onFocus={() => setIsFocused(true)}
            onBlur={() => setIsFocused(false)}
            placeholder="Type a message..."
            rows={1}
            className={cn(
              'w-full resize-none bg-transparent px-2 py-1.5 text-sm',
              'placeholder:text-muted-foreground/60',
              'focus:outline-none',
              'max-h-[120px] min-h-[36px]'
            )}
          />
        </div>

        {/* Action buttons */}
        <div className="flex shrink-0">
          <button
            onClick={() => setShowEmojis(!showEmojis)}
            className={cn(
              'btn-ghost h-9 w-9 rounded-lg btn-press',
              showEmojis && 'bg-secondary text-foreground'
            )}
            title="Emoji"
          >
            <Smile className="h-4 w-4" />
          </button>
          <button
            onClick={() => setIsRecording(true)}
            className="btn-ghost h-9 w-9 rounded-lg btn-press"
            title="Voice message"
          >
            <Mic className="h-4 w-4" />
          </button>
        </div>

        {/* Send button */}
        <button
          onClick={handleSend}
          disabled={!canSend}
          className={cn(
            'flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ink-transition btn-press',
            canSend
              ? 'bg-primary text-primary-foreground hover:opacity-90'
              : 'bg-secondary text-muted-foreground cursor-not-allowed'
          )}
          title="Send"
        >
          <Send className="h-4 w-4" />
        </button>
      </div>

      {/* Keyboard hint */}
      <div className="mt-2 flex items-center justify-end gap-1 text-[10px] text-muted-foreground/60">
        <kbd className="rounded bg-secondary px-1.5 py-0.5 font-mono">Enter</kbd>
        <span>to send</span>
        <span className="mx-1">·</span>
        <kbd className="rounded bg-secondary px-1.5 py-0.5 font-mono">Shift+Enter</kbd>
        <span>new line</span>
      </div>
    </div>
  );
}
