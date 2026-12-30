import { Navigate, Outlet } from 'react-router-dom';
import { useAuth } from '../auth';
import { BrandLockup } from './Brand';

export default function RequireAuth() {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen bg-paper flex items-center justify-center">
        <div className="rounded-lg bg-white border border-slate-200 px-8 py-6">
          <BrandLockup />
          <div className="mt-4 text-sm text-slate-500">正在进入控制台…</div>
        </div>
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace />;
  return <Outlet />;
}
