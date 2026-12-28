import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import api, { clearStoredTokens, getStoredTokens, setStoredTokens } from '../api/client';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  const fetchProfile = useCallback(async () => {
    const { access } = getStoredTokens();
    if (!access) {
      setUser(null);
      setLoading(false);
      return null;
    }
    try {
      const res = await api.get('/auth/profile/');
      setUser(res.data);
      return res.data;
    } catch {
      clearStoredTokens();
      setUser(null);
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchProfile();
    const onForcedLogout = () => {
      setUser(null);
      setLoading(false);
    };
    window.addEventListener('pg:logout', onForcedLogout);
    return () => window.removeEventListener('pg:logout', onForcedLogout);
  }, [fetchProfile]);

  const login = useCallback(async (email, password) => {
    const res = await api.post('/auth/login/', { email, password });
    setStoredTokens(res.data.tokens);
    setUser(res.data.user);
    return res.data.user;
  }, []);

  const register = useCallback(async (payload) => {
    const res = await api.post('/auth/register/', payload);
    setStoredTokens(res.data.tokens);
    setUser(res.data.user);
    return res.data.user;
  }, []);

  const logout = useCallback(async () => {
    const { refresh } = getStoredTokens();
    try {
      if (refresh) {
        await api.post('/auth/logout/', { refresh });
      }
    } catch {
      // Proceed with local token cleanup even if server blacklist call fails
    } finally {
      clearStoredTokens();
      setUser(null);
    }
  }, []);

  const updateUser = useCallback((nextUser) => {
    setUser(nextUser);
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        isAuthenticated: Boolean(user),
        login,
        register,
        logout,
        fetchProfile,
        updateUser,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
