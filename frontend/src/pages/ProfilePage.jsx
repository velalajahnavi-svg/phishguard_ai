import { useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Loader2,
  Lock,
  Save,
  UserCircle,
} from 'lucide-react';
import api, { extractApiError } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { formatDateTime } from '../utils/formatters';

export default function ProfilePage() {
  const { user, updateUser } = useAuth();

  const [profile, setProfile] = useState({
    username: user?.username || '',
    full_name: user?.full_name || '',
    organization: user?.organization || '',
    job_title: user?.job_title || '',
    enable_threat_intel: user?.enable_threat_intel ?? true,
  });
  const [profileMsg, setProfileMsg] = useState('');
  const [profileErr, setProfileErr] = useState('');
  const [savingProfile, setSavingProfile] = useState(false);

  const [passwords, setPasswords] = useState({
    current_password: '',
    new_password: '',
    new_password_confirm: '',
  });
  const [pwMsg, setPwMsg] = useState('');
  const [pwErr, setPwErr] = useState('');
  const [savingPw, setSavingPw] = useState(false);

  const handleSaveProfile = async (e) => {
    e.preventDefault();
    setProfileMsg('');
    setProfileErr('');
    setSavingProfile(true);
    try {
      const res = await api.patch('/auth/profile/', profile);
      updateUser(res.data);
      setProfileMsg('Profile and scanner preferences updated successfully.');
    } catch (err) {
      setProfileErr(extractApiError(err, 'Failed to update profile.'));
    } finally {
      setSavingProfile(false);
    }
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    setPwMsg('');
    setPwErr('');
    if (passwords.new_password !== passwords.new_password_confirm) {
      setPwErr('New passwords do not match.');
      return;
    }
    setSavingPw(true);
    try {
      await api.post('/auth/change-password/', passwords);
      setPwMsg('Password changed successfully.');
      setPasswords({ current_password: '', new_password: '', new_password_confirm: '' });
    } catch (err) {
      setPwErr(extractApiError(err, 'Failed to change password.'));
    } finally {
      setSavingPw(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-extrabold text-white sm:text-3xl">Profile &amp; Settings</h1>
        <p className="mt-1 text-sm text-slate-400">
          Manage your account details, default threat intelligence preference, and password.
        </p>
      </div>

      {/* Account Overview */}
      <div className="glass-card grid gap-4 p-6 sm:grid-cols-4">
        <div>
          <p className="text-xs text-slate-400">Email</p>
          <p className="mt-1 truncate text-sm font-semibold text-white">{user?.email}</p>
        </div>
        <div>
          <p className="text-xs text-slate-400">Total Scans</p>
          <p className="mt-1 text-xl font-extrabold text-cyan-300">{user?.total_scans ?? 0}</p>
        </div>
        <div>
          <p className="text-xs text-slate-400">URL / QR Split</p>
          <p className="mt-1 text-sm font-semibold text-white">
            {user?.url_scans ?? 0} URL · {user?.qr_scans ?? 0} QR
          </p>
        </div>
        <div>
          <p className="text-xs text-slate-400">Member Since</p>
          <p className="mt-1 text-sm font-medium text-slate-200">
            {formatDateTime(user?.date_joined)}
          </p>
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Profile Form */}
        <form onSubmit={handleSaveProfile} className="glass-card space-y-4 p-6">
          <div className="flex items-center gap-2.5">
            <UserCircle className="h-5 w-5 text-cyan-400" />
            <h2 className="text-base font-bold text-white">Account Profile</h2>
          </div>

          {profileMsg && (
            <div className="flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-300">
              <CheckCircle2 className="h-4 w-4 shrink-0" /> {profileMsg}
            </div>
          )}
          {profileErr && (
            <div className="flex items-center gap-2 rounded-xl border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-300">
              <AlertCircle className="h-4 w-4 shrink-0" /> {profileErr}
            </div>
          )}

          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">Username</label>
            <input
              type="text"
              required
              value={profile.username}
              onChange={(e) => setProfile((p) => ({ ...p, username: e.target.value }))}
              className="input-cyber"
            />
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">Full Name</label>
            <input
              type="text"
              value={profile.full_name}
              onChange={(e) => setProfile((p) => ({ ...p, full_name: e.target.value }))}
              className="input-cyber"
            />
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">Organization</label>
              <input
                type="text"
                value={profile.organization}
                onChange={(e) => setProfile((p) => ({ ...p, organization: e.target.value }))}
                className="input-cyber"
              />
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">Role / Title</label>
              <input
                type="text"
                value={profile.job_title}
                onChange={(e) => setProfile((p) => ({ ...p, job_title: e.target.value }))}
                placeholder="Security Analyst"
                className="input-cyber"
              />
            </div>
          </div>

          <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-navy-700 bg-navy-950/70 p-3.5 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={profile.enable_threat_intel}
              onChange={(e) =>
                setProfile((p) => ({ ...p, enable_threat_intel: e.target.checked }))
              }
              className="mt-0.5 h-4 w-4 rounded border-navy-600 bg-navy-950 text-cyan-500"
            />
            <span>
              <strong className="text-white">Enable Threat Intelligence by default</strong>
              <br />
              Automatically query configured backend APIs (Google Safe Browsing / VirusTotal) during URL and QR scans.
            </span>
          </label>

          <button type="submit" disabled={savingProfile} className="btn-primary">
            {savingProfile ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
            Save Preferences
          </button>
        </form>

        {/* Change Password Form */}
        <form onSubmit={handleChangePassword} className="glass-card space-y-4 p-6">
          <div className="flex items-center gap-2.5">
            <Lock className="h-5 w-5 text-cyan-400" />
            <h2 className="text-base font-bold text-white">Change Password</h2>
          </div>

          {pwMsg && (
            <div className="flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-300">
              <CheckCircle2 className="h-4 w-4 shrink-0" /> {pwMsg}
            </div>
          )}
          {pwErr && (
            <div className="flex items-center gap-2 rounded-xl border border-red-500/40 bg-red-500/10 p-3 text-xs text-red-300">
              <AlertCircle className="h-4 w-4 shrink-0" /> {pwErr}
            </div>
          )}

          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">
              Current Password
            </label>
            <input
              type="password"
              required
              autoComplete="current-password"
              value={passwords.current_password}
              onChange={(e) =>
                setPasswords((p) => ({ ...p, current_password: e.target.value }))
              }
              className="input-cyber"
            />
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">
              New Password
            </label>
            <input
              type="password"
              required
              minLength={8}
              autoComplete="new-password"
              value={passwords.new_password}
              onChange={(e) =>
                setPasswords((p) => ({ ...p, new_password: e.target.value }))
              }
              className="input-cyber"
            />
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-slate-300">
              Confirm New Password
            </label>
            <input
              type="password"
              required
              minLength={8}
              autoComplete="new-password"
              value={passwords.new_password_confirm}
              onChange={(e) =>
                setPasswords((p) => ({ ...p, new_password_confirm: e.target.value }))
              }
              className="input-cyber"
            />
          </div>

          <button type="submit" disabled={savingPw} className="btn-secondary">
            {savingPw ? <Loader2 className="h-4 w-4 animate-spin" /> : <Lock className="h-4 w-4" />}
            Update Password
          </button>
        </form>
      </div>
    </div>
  );
}
