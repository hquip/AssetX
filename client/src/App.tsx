import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider } from './auth';
import Layout from './components/Layout';
import RequireAuth from './components/RequireAuth';
import Login from './pages/Login';
import Register from './pages/Register';
import Renewal from './pages/Renewal';
import Dashboard from './pages/Dashboard';
import Assets from './pages/Assets';
import MobileAssets from './pages/MobileAssets';
import WebsiteWatch from './pages/WebsiteWatch';
import SrcRankWatch from './pages/SrcRankWatch';
import Tasks from './pages/Tasks';
import Vendors from './pages/Vendors';
import Scopes from './pages/Scopes';
import Settings from './pages/Settings';
import Rules from './pages/Rules';
import Feedback from './pages/Feedback';
import Ghost from './pages/Ghost';

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={<Register />} />
          <Route path="/renew" element={<Renewal />} />
          <Route element={<RequireAuth />}>
            <Route element={<Layout />}>
              <Route path="/" element={<Dashboard />} />
              <Route path="/assets" element={<Assets />} />
              <Route path="/mobile-assets" element={<MobileAssets />} />
              <Route path="/website-watch" element={<WebsiteWatch />} />
              <Route path="/src-rank" element={<SrcRankWatch />} />
              <Route path="/tasks" element={<Tasks />} />
              <Route path="/vendors" element={<Vendors />} />
              <Route path="/scopes" element={<Scopes />} />
              <Route path="/rules" element={<Rules />} />
              <Route path="/settings" element={<Settings />} />
              <Route path="/feedback" element={<Feedback />} />
              <Route path="/ghost" element={<Ghost />} />
            </Route>
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
