import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { TicTacToe } from '@/components/tictactoe/TicTacToe';
import './index.css';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <TicTacToe />
  </StrictMode>
);
