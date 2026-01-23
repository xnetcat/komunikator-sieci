import { useState, useRef, useCallback } from 'react';
import { Upload, X, File, Image, Film, Music, FileText, Loader2 } from 'lucide-react';
import { cn, formatFileSize } from '@/lib/utils';

interface FileUploadProps {
  onUpload: (file: File) => Promise<void>;
  maxSize?: number; // in bytes, default 100MB
  accept?: string;
  className?: string;
}

interface UploadingFile {
  file: File;
  progress: number;
  error?: string;
}

function getFileIcon(mimeType: string) {
  if (mimeType.startsWith('image/')) return Image;
  if (mimeType.startsWith('video/')) return Film;
  if (mimeType.startsWith('audio/')) return Music;
  if (mimeType.includes('pdf') || mimeType.includes('document')) return FileText;
  return File;
}

export function FileUpload({ onUpload, maxSize = 100 * 1024 * 1024, accept, className }: FileUploadProps) {
  const [isDragging, setIsDragging] = useState(false);
  const [uploadingFiles, setUploadingFiles] = useState<UploadingFile[]>([]);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const handleDragOver = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(true);
  }, []);

  const handleDragLeave = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
  }, []);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);

    const files = Array.from(e.dataTransfer.files);
    handleFiles(files);
  }, []);

  const handleFiles = async (files: File[]) => {
    for (const file of files) {
      if (file.size > maxSize) {
        setUploadingFiles(prev => [...prev, {
          file,
          progress: 0,
          error: `File too large. Max size: ${formatFileSize(maxSize)}`
        }]);
        continue;
      }

      setUploadingFiles(prev => [...prev, { file, progress: 0 }]);

      try {
        // Simulate progress updates
        const progressInterval = setInterval(() => {
          setUploadingFiles(prev => prev.map(uf =>
            uf.file === file && uf.progress < 90
              ? { ...uf, progress: uf.progress + 10 }
              : uf
          ));
        }, 100);

        await onUpload(file);

        clearInterval(progressInterval);
        setUploadingFiles(prev => prev.map(uf =>
          uf.file === file ? { ...uf, progress: 100 } : uf
        ));

        // Remove from list after success
        setTimeout(() => {
          setUploadingFiles(prev => prev.filter(uf => uf.file !== file));
        }, 1000);
      } catch (error) {
        setUploadingFiles(prev => prev.map(uf =>
          uf.file === file ? { ...uf, error: 'Upload failed' } : uf
        ));
      }
    }
  };

  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files) {
      handleFiles(Array.from(e.target.files));
    }
  };

  const removeFile = (file: File) => {
    setUploadingFiles(prev => prev.filter(uf => uf.file !== file));
  };

  return (
    <div className={cn('space-y-3', className)}>
      {/* Drop zone */}
      <div
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        onClick={() => fileInputRef.current?.click()}
        className={cn(
          'relative flex flex-col items-center justify-center rounded-xl border-2 border-dashed p-6 transition-all cursor-pointer',
          isDragging
            ? 'border-primary bg-primary/5 scale-[1.02]'
            : 'border-border hover:border-primary/50 hover:bg-muted/50'
        )}
      >
        <input
          ref={fileInputRef}
          type="file"
          multiple
          accept={accept}
          onChange={handleInputChange}
          className="hidden"
        />

        <div className={cn(
          'flex h-12 w-12 items-center justify-center rounded-full transition-colors',
          isDragging ? 'bg-primary/10 text-primary' : 'bg-muted text-muted-foreground'
        )}>
          <Upload className="h-6 w-6" />
        </div>

        <p className="mt-3 text-sm font-medium">
          {isDragging ? 'Drop files here' : 'Drag & drop files or click to browse'}
        </p>
        <p className="mt-1 text-xs text-muted-foreground">
          Max file size: {formatFileSize(maxSize)}
        </p>
      </div>

      {/* Uploading files */}
      {uploadingFiles.length > 0 && (
        <div className="space-y-2">
          {uploadingFiles.map((uf, index) => {
            const Icon = getFileIcon(uf.file.type);
            return (
              <div
                key={`${uf.file.name}-${index}`}
                className={cn(
                  'flex items-center gap-3 rounded-lg border p-3',
                  uf.error ? 'border-destructive/50 bg-destructive/5' : 'border-border'
                )}
              >
                <div className={cn(
                  'flex h-10 w-10 items-center justify-center rounded-lg',
                  uf.error ? 'bg-destructive/10 text-destructive' : 'bg-muted text-muted-foreground'
                )}>
                  <Icon className="h-5 w-5" />
                </div>

                <div className="flex-1 min-w-0">
                  <p className="text-sm font-medium truncate">{uf.file.name}</p>
                  <p className="text-xs text-muted-foreground">
                    {uf.error || formatFileSize(uf.file.size)}
                  </p>

                  {!uf.error && uf.progress < 100 && (
                    <div className="mt-1 h-1 w-full overflow-hidden rounded-full bg-muted">
                      <div
                        className="h-full bg-primary transition-all duration-200"
                        style={{ width: `${uf.progress}%` }}
                      />
                    </div>
                  )}
                </div>

                <button
                  onClick={(e) => {
                    e.stopPropagation();
                    removeFile(uf.file);
                  }}
                  className="flex h-8 w-8 items-center justify-center rounded-lg text-muted-foreground hover:bg-muted hover:text-foreground transition-colors"
                >
                  {uf.progress < 100 && !uf.error ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : (
                    <X className="h-4 w-4" />
                  )}
                </button>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
