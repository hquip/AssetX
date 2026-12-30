import { Navigate } from 'react-router-dom';
import { useAuth } from '../auth';
import FeedbackManagement from '../components/FeedbackManagement';

export default function Feedback() {
  const { user } = useAuth();
  // 侧栏入口只给管理员；普通账号手敲 /feedback 进来直接送回总览，别让他看一个 403 报错框
  if (user?.role !== 'admin') return <Navigate to="/" replace />;
  return (
    <div className="max-w-6xl">
      <FeedbackManagement />
    </div>
  );
}
