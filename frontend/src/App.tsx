import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { Navbar } from './components/Navbar';
import { LandingPage } from './pages/LandingPage';
import { IssuerDashboard } from './pages/issuer/IssuerDashboard';
import { RecruiterDashboard } from './pages/recruiter/RecruiterDashboard';
import { StudentDashboard } from './pages/student/StudentDashboard';

export function App() {
  return (
    <BrowserRouter>
      <div className="min-h-screen bg-[#060A13] text-slate-100">
        <Navbar />
        <main>
          <Routes>
            <Route path="/" element={<LandingPage />} />
            <Route path="/student" element={<StudentDashboard />} />
            <Route path="/recruiter" element={<RecruiterDashboard />} />
            <Route path="/issuer" element={<IssuerDashboard />} />
            <Route path="*" element={<LandingPage />} />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  );
}

export default App;
