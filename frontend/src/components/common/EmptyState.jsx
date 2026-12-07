import { Shield } from 'lucide-react'

export default function EmptyState({ icon: Icon = Shield, title, description, action }) {
  return (
    <div className="flex flex-col items-center justify-center py-20 gap-4 text-center">
      <div className="p-4 bg-navy-600 rounded-full">
        <Icon className="h-10 w-10 text-gray-500" />
      </div>
      <div>
        <h3 className="text-lg font-semibold text-gray-300">{title}</h3>
        {description && <p className="text-sm text-gray-500 mt-1 max-w-sm">{description}</p>}
      </div>
      {action && <div className="mt-2">{action}</div>}
    </div>
  )
}
