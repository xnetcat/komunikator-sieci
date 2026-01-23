import { useState, useEffect } from 'react';
import { Play, Download, File, Music, FileText, Loader2 } from 'lucide-react';
import { cn, formatFileSize, isImageMimeType, isVideoMimeType, isAudioMimeType } from '@/lib/utils';
import { api } from '@/services/api';
import type { Attachment } from '@/types';

interface MediaPreviewProps {
  attachment: Attachment;
  onImageClick?: (attachment: Attachment) => void;
  className?: string;
}

export function MediaPreview({ attachment, onImageClick, className }: MediaPreviewProps) {
  const [isLoading, setIsLoading] = useState(true);
  const [hasError, setHasError] = useState(false);
  const [blobUrl, setBlobUrl] = useState<string | null>(null);

  const isImage = isImageMimeType(attachment.mime_type);
  const isVideo = isVideoMimeType(attachment.mime_type);
  const isAudio = isAudioMimeType(attachment.mime_type);

  // Fetch media with auth
  useEffect(() => {
    let cancelled = false;

    const fetchMedia = async () => {
      if (!isImage && !isVideo) {
        setIsLoading(false);
        return;
      }

      setIsLoading(true);
      setHasError(false);
      try {
        const url = attachment.thumbnail_url || attachment.url;
        const blob = await api.fetchMediaAsBlob(url);
        if (!cancelled) {
          setBlobUrl(blob);
        }
      } catch (e) {
        console.error('Failed to load media:', e);
        if (!cancelled) {
          setHasError(true);
        }
      } finally {
        if (!cancelled) {
          setIsLoading(false);
        }
      }
    };

    fetchMedia();

    return () => {
      cancelled = true;
      if (blobUrl) {
        URL.revokeObjectURL(blobUrl);
      }
    };
  }, [attachment.url, attachment.thumbnail_url, isImage, isVideo]);

  const handleDownload = async () => {
    try {
      const url = await api.fetchMediaAsBlob(attachment.url);
      const link = document.createElement('a');
      link.href = url;
      link.download = attachment.filename;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      URL.revokeObjectURL(url);
    } catch (e) {
      console.error('Failed to download file:', e);
    }
  };

  // Image preview
  if (isImage) {
    return (
      <div
        className={cn(
          'relative overflow-hidden rounded-lg cursor-pointer group',
          className
        )}
        onClick={() => onImageClick?.(attachment)}
      >
        {isLoading && (
          <div className="flex items-center justify-center h-32 bg-muted">
            <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
          </div>
        )}
        {hasError ? (
          <div className="flex items-center justify-center h-32 bg-muted text-muted-foreground">
            <File className="h-8 w-8" />
          </div>
        ) : blobUrl ? (
          <img
            src={blobUrl}
            alt={attachment.filename}
            className={cn(
              'max-w-full max-h-64 object-cover transition-transform group-hover:scale-105',
              isLoading && 'opacity-0'
            )}
          />
        ) : null}
        <div className="absolute inset-0 bg-black/0 group-hover:bg-black/10 transition-colors" />
      </div>
    );
  }

  // Video preview
  if (isVideo) {
    return (
      <div className={cn('relative overflow-hidden rounded-lg', className)}>
        {isLoading ? (
          <div className="flex items-center justify-center h-32 bg-muted">
            <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
          </div>
        ) : blobUrl ? (
          <div
            className="relative cursor-pointer group"
            onClick={() => onImageClick?.(attachment)}
          >
            <video
              src={blobUrl}
              className="max-w-full max-h-64 object-cover"
              muted
            />
            <div className="absolute inset-0 flex items-center justify-center bg-black/30 group-hover:bg-black/40 transition-colors">
              <div className="flex h-14 w-14 items-center justify-center rounded-full bg-white/90 shadow-lg group-hover:scale-110 transition-transform">
                <Play className="h-6 w-6 text-gray-900 ml-1" />
              </div>
            </div>
          </div>
        ) : hasError ? (
          <div className="flex items-center justify-center h-32 bg-muted text-muted-foreground">
            <File className="h-8 w-8" />
          </div>
        ) : null}
      </div>
    );
  }

  // Audio preview
  if (isAudio) {
    return (
      <div className={cn('flex items-center gap-3 p-3 rounded-lg bg-muted', className)}>
        <div className="flex h-10 w-10 items-center justify-center rounded-full bg-primary/10 text-primary">
          <Music className="h-5 w-5" />
        </div>
        <div className="flex-1 min-w-0">
          <p className="text-sm font-medium truncate">{attachment.filename}</p>
          <p className="text-xs text-muted-foreground">{formatFileSize(attachment.file_size)}</p>
        </div>
        <button
          onClick={handleDownload}
          className="flex h-8 w-8 items-center justify-center rounded-lg text-muted-foreground hover:bg-background hover:text-primary transition-colors"
        >
          <Download className="h-4 w-4" />
        </button>
      </div>
    );
  }

  // Generic file preview
  const FileIcon = attachment.mime_type.includes('pdf') ? FileText : File;

  return (
    <div
      className={cn(
        'flex items-center gap-3 p-3 rounded-lg bg-muted hover:bg-muted/80 transition-colors cursor-pointer group',
        className
      )}
      onClick={handleDownload}
    >
      <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-background text-muted-foreground group-hover:text-primary transition-colors">
        <FileIcon className="h-5 w-5" />
      </div>
      <div className="flex-1 min-w-0">
        <p className="text-sm font-medium truncate group-hover:text-primary transition-colors">
          {attachment.filename}
        </p>
        <p className="text-xs text-muted-foreground">
          {formatFileSize(attachment.file_size)}
        </p>
      </div>
      <Download className="h-4 w-4 text-muted-foreground group-hover:text-primary transition-colors" />
    </div>
  );
}
