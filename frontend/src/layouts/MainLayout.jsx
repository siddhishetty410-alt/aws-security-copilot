import Sidebar from './Sidebar'
import TopBar from './TopBar'

export default function MainLayout({ children, title }) {
  return (
    <div className="flex min-h-screen bg-navy-900">
      <Sidebar />
      <div className="flex-1 flex flex-col ml-64">
        <TopBar title={title} />
        <main className="flex-1 p-6 overflow-auto">
          {children}
        </main>
      </div>
    </div>
  )
}
