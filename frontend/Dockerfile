FROM node:20-alpine AS build

WORKDIR /app
COPY package*.json ./
RUN npm ci

ARG VITE_API_BASE=http://127.0.0.1:8000
ARG VITE_ANGELONE_URL=http://127.0.0.1:8001
ENV VITE_API_BASE=${VITE_API_BASE}
ENV VITE_ANGELONE_URL=${VITE_ANGELONE_URL}

COPY . .
RUN npm run build

FROM nginx:alpine
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
