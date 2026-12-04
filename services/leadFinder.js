'use strict';
const https = require('node:https');
const { URL } = require('node:url');

async function scrapeGoogleMaps(query, apiKey, maxResults = 20) {
  if (!apiKey) throw new Error('Google Maps API Key missing.');

  return new Promise((resolve, reject) => {
    try {
      const searchUrl = new URL('https://maps.googleapis.com/maps/api/place/textsearch/json');
      searchUrl.searchParams.append('query', query);
      searchUrl.searchParams.append('key', apiKey);

      const req = https.get(searchUrl.toString(), (res) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', async () => {
          try {
            const result = JSON.parse(data);
            if (!result.results || result.results.length === 0) {
              return resolve({ error: 'No businesses found for this query.' });
            }

            const leads = [];
            for (const place of result.results.slice(0, maxResults)) {
              const detailsUrl = new URL('https://maps.googleapis.com/maps/api/place/details/json');
              detailsUrl.searchParams.append('place_id', place.place_id);
              detailsUrl.searchParams.append('fields', 'name,formatted_address,website,formatted_phone_number');
              detailsUrl.searchParams.append('key', apiKey);

              await new Promise(r => setTimeout(r, 250));

              try {
                const detRes = await new Promise((dResolve, dReject) => {
                  https.get(detailsUrl.toString(), (dRes) => {
                    let dData = '';
                    dRes.on('data', c => dData += c);
                    dRes.on('end', () => dResolve(JSON.parse(dData)));
                    dRes.on('error', dReject);
                  }).on('error', dReject);
                });

                const detail = detRes.data.result;
                if (detail.website) {
                  leads.push({
                    name: detail.name,
                    address: detail.formatted_address,
                    phone: detail.formatted_phone_number || 'N/A',
                    website: detail.website
                  });
                }
              } catch (e) {
                console.log(`Skipped ${place.name}: ${e.message}`);
              }
            }
            resolve({ leads });
          } catch (e) {
            reject(e);
          }
        });
      });
      req.on('error', reject);
    } catch (e) {
      reject(e);
    }
  });
}

module.exports = { scrapeGoogleMaps };