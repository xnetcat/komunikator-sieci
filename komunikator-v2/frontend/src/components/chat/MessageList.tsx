import { useEffect, useRef, useState } from 'react';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { useMessageStore } from '@/stores/messageStore';
import { useRoomStore } from '@/stores/roomStore';
import { useUserStore } from '@/stores/userStore';
import { useAuthStore } from '@/stores/authStore';
import { cn, formatMessageTime, getInitials } from '@/lib/utils';
import { VoiceMessagePlayer } from '@/components/media/VoiceMessagePlayer';
import { MediaPreview } from '@/components/media/MediaPreview';
import { ImageLightbox } from '@/components/media/ImageLightbox';
import type { Message, Attachment } from '@/types';

export function MessageList() {
  const { currentRoomId } = useRoomStore();
  const { messagesByRoom, isLoadingByRoom, fetchMessages, getTypingUsers } = useMessageStore();
  const { users } = useUserStore();
  const { user: currentUser } = useAuthStore();
  const scrollRef = useRef<HTMLDivElement>(null);
  const prevMessageCountRef = useRef(0);
  const [lightboxAttachment, setLightboxAttachment] = useState<Attachment | null>(null);
  const [lightboxAttachments, setLightboxAttachments] = useState<Attachment[]>([]);

  const messages = currentRoomId ? messagesByRoom[currentRoomId] || [] : [];
  const typingUsers = currentRoomId ? getTypingUsers(currentRoomId) : [];
  const isLoading = currentRoomId ? isLoadingByRoom[currentRoomId] : false;

  // Collect all media attachments for lightbox navigation
  const allMediaAttachments = messages.flatMap(m =>
    m.attachments?.filter(a =>
      a.mime_type.startsWith('image/') || a.mime_type.startsWith('video/')
    ) || []
  );

  useEffect(() => {
    if (currentRoomId) {
      fetchMessages(currentRoomId);
    }
  }, [currentRoomId, fetchMessages]);

  useEffect(() => {
    if (messages.length > prevMessageCountRef.current) {
      scrollRef.current?.scrollIntoView({ behavior: 'smooth' });
    }
    prevMessageCountRef.current = messages.length;
  }, [messages.length]);

  const renderMessage = (message: Message, index: number) => {
    const sender = users[message.sender_id];
    const isOwnMessage = message.sender_id === currentUser?.id;
    const prevMessage = messages[index - 1];
    const nextMessage = messages[index + 1];
    const isFirstInGroup = !prevMessage || prevMessage.sender_id !== message.sender_id;
    const isLastInGroup = !nextMessage || nextMessage.sender_id !== message.sender_id;

    return (
      <div
        key={message.id}
        data-message-id={message.id}
        className={cn(
          'flex gap-2.5 px-4 transition-colors',
          isOwnMessage ? 'flex-row-reverse' : 'flex-row',
          !isFirstInGroup && 'mt-0.5',
          isFirstInGroup && index > 0 && 'mt-3'
        )}
      >
        {/* Avatar */}
        {isFirstInGroup ? (
          <Avatar className="h-8 w-8 shrink-0">
            {sender?.avatar_url ? (
              <AvatarImage src={sender.avatar_url} alt={sender.display_name || sender.username} />
            ) : null}
            <AvatarFallback className={cn(
              'text-xs font-medium',
              isOwnMessage
                ? 'bg-primary text-primary-foreground'
                : 'bg-secondary text-secondary-foreground'
            )}>
              {getInitials(sender?.display_name || sender?.username || '?')}
            </AvatarFallback>
          </Avatar>
        ) : (
          <div className="w-8 shrink-0" />
        )}

        {/* Message content */}
        <div className={cn('flex flex-col max-w-[70%]', isOwnMessage ? 'items-end' : 'items-start')}>
          {/* Sender name and time */}
          {isFirstInGroup && (
            <div className={cn(
              'flex items-center gap-2 mb-1 px-1',
              isOwnMessage ? 'flex-row-reverse' : 'flex-row'
            )}>
              <span className="text-xs font-medium text-foreground">
                {isOwnMessage ? 'You' : (sender?.display_name || sender?.username || 'Unknown')}
              </span>
              <span className="text-[11px] text-muted-foreground">
                {formatMessageTime(message.created_at)}
              </span>
            </div>
          )}

          {/* Message bubble */}
          <div
            className={cn(
              'group relative',
              isOwnMessage ? 'message-in-right' : 'message-in-left'
            )}
          >
            <div
              className={cn(
                'text-sm leading-relaxed overflow-hidden',
                isOwnMessage
                  ? 'bg-primary text-primary-foreground'
                  : 'bg-secondary text-secondary-foreground',
                // Rounded corners based on position
                isFirstInGroup && isLastInGroup && 'rounded-2xl',
                isFirstInGroup && !isLastInGroup && (isOwnMessage ? 'rounded-2xl rounded-br-md' : 'rounded-2xl rounded-bl-md'),
                !isFirstInGroup && isLastInGroup && (isOwnMessage ? 'rounded-2xl rounded-tr-md' : 'rounded-2xl rounded-tl-md'),
                !isFirstInGroup && !isLastInGroup && (isOwnMessage ? 'rounded-xl rounded-r-md' : 'rounded-xl rounded-l-md'),
                // Only add padding if there's text content or voice message
                (message.content || message.message_type === 'voice') && 'px-3.5 py-2'
              )}
            >
              {message.message_type === 'voice' ? (
                <VoiceMessagePlayer
                  voiceUrl={`/api/voice/${message.id}`}
                  duration={message.voice_message?.duration_ms || 0}
                  waveform={message.voice_message?.waveform || []}
                  isOwnMessage={isOwnMessage}
                />
              ) : message.content && message.content !== '📎' && !message.content.includes('Voice message') ? (
                <p className="whitespace-pre-wrap break-words">{message.content}</p>
              ) : null}

              {/* Render attachments */}
              {message.attachments && message.attachments.length > 0 && (
                <div className={cn(
                  'space-y-2',
                  message.content && message.content !== '📎' && 'mt-2 pt-2 border-t border-current/10'
                )}>
                  {message.attachments.map((attachment) => (
                    <MediaPreview
                      key={attachment.id}
                      attachment={attachment}
                      onImageClick={(a) => {
                        setLightboxAttachment(a);
                        setLightboxAttachments(allMediaAttachments);
                      }}
                    />
                  ))}
                </div>
              )}
            </div>

            {/* Hover timestamp */}
            {!isFirstInGroup && (
              <div className={cn(
                'absolute top-1/2 -translate-y-1/2 opacity-0 group-hover:opacity-100 ink-transition pointer-events-none',
                isOwnMessage ? '-left-14' : '-right-14'
              )}>
                <span className="text-[10px] text-muted-foreground whitespace-nowrap">
                  {formatMessageTime(message.created_at)}
                </span>
              </div>
            )}
          </div>

          {/* Reactions */}
          {message.reactions.length > 0 && (
            <div className={cn(
              'flex gap-1 mt-1 px-1',
              isOwnMessage ? 'flex-row-reverse' : 'flex-row'
            )}>
              {Array.from(new Set(message.reactions.map((r) => r.emoji))).map((emoji) => {
                const count = message.reactions.filter((r) => r.emoji === emoji).length;
                const hasReacted = message.reactions.some(
                  (r) => r.emoji === emoji && r.user_id === currentUser?.id
                );
                return (
                  <button
                    key={emoji}
                    className={cn(
                      'inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs ink-transition',
                      hasReacted
                        ? 'bg-primary/15 text-primary'
                        : 'bg-secondary hover:bg-muted'
                    )}
                  >
                    <span>{emoji}</span>
                    {count > 1 && <span className="text-[10px] font-medium">{count}</span>}
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </div>
    );
  };

  return (
    <>
    <ScrollArea className="flex-1">
      <div className="flex flex-col py-4">
        {isLoading && messages.length === 0 ? (
          <MessagesSkeleton />
        ) : messages.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-16 text-center animate-fade-in">
            <p className="text-sm text-muted-foreground">No messages yet</p>
            <p className="text-xs text-muted-foreground/70 mt-1">Start the conversation</p>
          </div>
        ) : (
          messages.map((message, index) => renderMessage(message, index))
        )}

        {/* Typing indicator */}
        {typingUsers.length > 0 && (
          <div className="flex gap-2.5 px-4 mt-3 animate-fade-in">
            <div className="w-8 shrink-0" />
            <div className="bg-secondary rounded-2xl rounded-bl-md px-4 py-2.5">
              <div className="flex items-center gap-2">
                <div className="flex gap-1">
                  <span className="typing-dot h-1.5 w-1.5 rounded-full bg-muted-foreground/60" />
                  <span className="typing-dot h-1.5 w-1.5 rounded-full bg-muted-foreground/60" />
                  <span className="typing-dot h-1.5 w-1.5 rounded-full bg-muted-foreground/60" />
                </div>
                <span className="text-xs text-muted-foreground">
                  {typingUsers
                    .map((id) => users[id]?.display_name || users[id]?.username || 'Someone')
                    .join(', ')}{' '}
                  {typingUsers.length === 1 ? 'is' : 'are'} typing
                </span>
              </div>
            </div>
          </div>
        )}

        <div ref={scrollRef} className="h-4" />
      </div>
    </ScrollArea>

    {/* Image/Video Lightbox */}
    {lightboxAttachment && (
      <ImageLightbox
        attachment={lightboxAttachment}
        attachments={lightboxAttachments}
        onClose={() => setLightboxAttachment(null)}
        onNavigate={(a) => setLightboxAttachment(a)}
      />
    )}
  </>
  );
}

function MessagesSkeleton() {
  return (
    <div className="space-y-4 p-4 animate-fade-in">
      {/* Incoming message skeleton */}
      <div className="flex gap-2.5">
        <div className="h-8 w-8 rounded-full skeleton" />
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <div className="h-3 w-20 rounded skeleton" />
            <div className="h-2.5 w-12 rounded skeleton" />
          </div>
          <div className="h-16 w-48 rounded-2xl rounded-bl-md skeleton" />
        </div>
      </div>

      {/* Outgoing message skeleton */}
      <div className="flex gap-2.5 flex-row-reverse">
        <div className="h-8 w-8 rounded-full skeleton" />
        <div className="flex flex-col items-end space-y-2">
          <div className="flex items-center gap-2 flex-row-reverse">
            <div className="h-3 w-12 rounded skeleton" />
            <div className="h-2.5 w-12 rounded skeleton" />
          </div>
          <div className="h-10 w-36 rounded-2xl rounded-br-md skeleton" />
        </div>
      </div>

      {/* Incoming message skeleton */}
      <div className="flex gap-2.5">
        <div className="h-8 w-8 rounded-full skeleton" />
        <div className="space-y-2">
          <div className="flex items-center gap-2">
            <div className="h-3 w-24 rounded skeleton" />
            <div className="h-2.5 w-12 rounded skeleton" />
          </div>
          <div className="h-12 w-56 rounded-2xl rounded-bl-md skeleton" />
        </div>
      </div>

      {/* Outgoing message skeleton */}
      <div className="flex gap-2.5 flex-row-reverse">
        <div className="w-8 shrink-0" />
        <div className="flex flex-col items-end">
          <div className="h-8 w-28 rounded-xl rounded-tr-md skeleton" />
        </div>
      </div>
    </div>
  );
}
