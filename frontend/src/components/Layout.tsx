import { Outlet, Link, useNavigate, useLocation } from 'react-router-dom'
import { logout } from '../services/api'

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard' },
  { to: '/assess', label: 'New Assessment' },
  { to: '/portfolio', label: 'Portfolio' },
]

export default function Layout() {
  const navigate = useNavigate()
  const location = useLocation()

  const handleLogout = () => {
    logout()
    navigate('/login')
  }

  return (
    <div className="min-h-screen flex flex-col">
      {/* Header */}
      <header className="bg-brand-900 text-white">
        <div className="max-w-7xl mx-auto flex items-center justify-between px-6 py-4">
          <Link to="/" className="text-xl font-bold tracking-tight">
            Infrasure
          </Link>
          <nav className="flex items-center gap-6">
            {NAV_ITEMS.map((item) => (
              <Link
                key={item.to}
                to={item.to}
                className={`text-sm font-medium hover:text-brand-200 transition ${
                  location.pathname === item.to
                    ? 'text-white underline underline-offset-4'
                    : 'text-brand-200'
                }`}
              >
                {item.label}
              </Link>
            ))}
            <button
              onClick={handleLogout}
              className="ml-4 text-sm text-brand-200 hover:text-white transition"
            >
              Log out
            </button>
          </nav>
        </div>
      </header>

      {/* Main content */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-6 py-8">
        <Outlet />
      </main>

      {/* Footer */}
      <footer className="border-t border-gray-200 py-4 text-center text-xs text-gray-400">
        Infrasure Internet Risk Intelligence Platform &mdash; v0.1.0
      </footer>
    </div>
  )
}
