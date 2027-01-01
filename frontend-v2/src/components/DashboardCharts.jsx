import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import {
  Activity,
  Shield,
} from "lucide-react";

export default function DashboardCharts({
  activityData,
  severityData,
  totalAlerts,
  EmptyState,
}) {
  return (
    <section className="dashboard-grid">
      {/* RECENT ALERT ACTIVITY */}
      <div className="panel activity-panel">
        <div className="panel-heading">
          <div>
            <h3>Recent Alert Activity</h3>
            <p>
              Grouped by date from retrieved alert records
            </p>
          </div>

          <span className="panel-icon">
            <Activity size={18} />
          </span>
        </div>

        {activityData.length ? (
          <div className="chart-area">
            <ResponsiveContainer
              width="100%"
              height="100%"
            >
              <AreaChart data={activityData}>
                <defs>
                  <linearGradient
                    id="alertFill"
                    x1="0"
                    y1="0"
                    x2="0"
                    y2="1"
                  >
                    <stop
                      offset="0%"
                      stopColor="#43c8f5"
                      stopOpacity={0.35}
                    />

                    <stop
                      offset="95%"
                      stopColor="#43c8f5"
                      stopOpacity={0}
                    />
                  </linearGradient>
                </defs>

                <CartesianGrid
                  stroke="#243247"
                  strokeDasharray="3 3"
                />

                <XAxis
                  dataKey="date"
                  stroke="#8190a5"
                  tick={{ fontSize: 10 }}
                />

                <YAxis
                  allowDecimals={false}
                  stroke="#8190a5"
                  tick={{ fontSize: 10 }}
                />

                <Tooltip
                  contentStyle={{
                    background: "#111d2d",
                    border: "1px solid #31435b",
                    borderRadius: 8,
                  }}
                />

                <Area
                  type="monotone"
                  dataKey="alerts"
                  stroke="#43c8f5"
                  fill="url(#alertFill)"
                  strokeWidth={2}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <EmptyState
            text="No alert activity data available."
          />
        )}
      </div>

      {/* ALERT SEVERITY */}
      <div className="panel severity-panel">
        <div className="panel-heading">
          <div>
            <h3>Alert Severity</h3>
            <p>
              Distribution from backend statistics
            </p>
          </div>

          <span className="panel-icon">
            <Shield size={18} />
          </span>
        </div>

        {severityData.length ? (
          <>
            <div className="severity-chart">
              <ResponsiveContainer
                width="100%"
                height="100%"
              >
                <PieChart>
                  <Pie
                    data={severityData}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={55}
                    outerRadius={82}
                    paddingAngle={4}
                  >
                    {severityData.map((entry) => (
                      <Cell
                        key={entry.name}
                        fill={entry.color}
                      />
                    ))}
                  </Pie>

                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>

              <div className="severity-total">
                <strong>{totalAlerts}</strong>
                <span>ALERTS</span>
              </div>
            </div>

            <div className="severity-legend">
              {severityData.map((item) => (
                <span key={item.name}>
                  <i
                    style={{
                      background: item.color,
                    }}
                  />

                  {item.name}: {item.value}
                </span>
              ))}
            </div>
          </>
        ) : (
          <EmptyState
            text="No severity data available."
          />
        )}
      </div>
    </section>
  );
}
