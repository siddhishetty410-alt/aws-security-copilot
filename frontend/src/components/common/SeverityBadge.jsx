export default function SeverityBadge({ severity }) {
  const classes = {
    CRITICAL: 'badge-critical',
    HIGH: 'badge-high',
    MEDIUM: 'badge-medium',
    LOW: 'badge-low',
  }
  return (
    <span className={classes[severity] || 'badge-low'}>
      {severity}
    </span>
  )
}
