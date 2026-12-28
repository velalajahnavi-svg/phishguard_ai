import { Navigate, Route, Routes } from 'react-router-dom';
import AppLayout from './components/AppLayout';
import ProtectedRoute from './components/ProtectedRoute';
import AnalyticsPage from './pages/AnalyticsPage';
import DashboardPage from './pages/DashboardPage';
import LandingPage from './pages/LandingPage';
import LoginPage from './pages/LoginPage';
import ProfilePage from './pages/ProfilePage';
import QRScannerPage from './pages/QRScannerPage';
import RegisterPage from './pages/RegisterPage';
import ScanDetailPage from './pages/ScanDetailPage';
import ScanHistoryPage from './pages/ScanHistoryPage';
import URLScannerPage from './pages/URLScannerPage';

export default function App() {
  return (
    <Routes>
      {/* Public Routes */}
      <Route path="/" element={<LandingPage />} />
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />

      {/* Protected Workspace Routes */}
      <Route
        element={
          <ProtectedRoute>
            <AppLayout />
          </ProtectedRoute>
        }
      >
        <Route path="/dashboard" element={<DashboardPage />} />
        <Route path="/scanner/url" element={<URLScannerPage />} />
        <Route path="/scanner/qr" element={<QRScannerPage />} />
        <Route path="/history" element={<ScanHistoryPage />} />
        <Route path="/analytics" element={<AnalyticsPage />} />
        <Route path="/scans/:id" element={<ScanDetailPage />} />
        <Route path="/profile" element={<ProfilePage />} />
      </Route>

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
