import { useCallback, useEffect, useState } from 'react';
import { AuthScreen, type AuthenticatedState } from './components/AuthScreen';
import { ChatWorkspace } from './components/ChatWorkspace';
import { logoutSession } from './lib/api';
import { zeroKeyBundle } from './lib/crypto';

export default function App() {
  // Session token and derived private keys live strictly in JS memory, never localStorage.
  const [authState, setAuthState] = useState<AuthenticatedState | null>(null);

  const handleSignOut = useCallback(() => {
    setAuthState((prev) => {
      if (prev) {
        void logoutSession(prev.sessionToken);
        zeroKeyBundle(prev.keyBundle);
      }
      return null;
    });
  }, []);

  useEffect(() => {
    return () => {
      if (authState) {
        zeroKeyBundle(authState.keyBundle);
      }
    };
  }, [authState]);

  if (!authState) {
    return <AuthScreen onAuthenticated={setAuthState} />;
  }

  return (
    <ChatWorkspace
      sessionToken={authState.sessionToken}
      user={authState.user}
      keyBundle={authState.keyBundle}
      onSignOut={handleSignOut}
    />
  );
}
