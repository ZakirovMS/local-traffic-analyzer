export const overviewMock = {
  totalGroups: 12480,
  maliciousGroups: 342,
  belowThresholdGroups: 12138,
  averageMaliciousProbability: 0.08,

  trafficTrend: [
    { time: '00:00', groups: 420 },
    { time: '02:00', groups: 310 },
    { time: '04:00', groups: 280 },
    { time: '06:00', groups: 510 },
    { time: '08:00', groups: 890 },
    { time: '10:00', groups: 1120 },
    { time: '12:00', groups: 980 },
    { time: '14:00', groups: 1340 },
    { time: '16:00', groups: 1180 },
    { time: '18:00', groups: 920 },
    { time: '20:00', groups: 760 },
    { time: '22:00', groups: 540 },
  ],

  protocols: [
    { name: 'TCP', value: 74 },
    { name: 'UDP', value: 26 },
  ],

  byteVolumes: [
    { name: 'Original endpoint', mb: 128 },
    { name: 'Responder', mb: 86 },
  ],
}
